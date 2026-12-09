import dgram from 'node:dgram';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { expandSharedSecret, header, open, rawPublicKey, ReplayWindow, seal } from './protocol.mjs';
import { startAdmin } from './admin.mjs';

const port = Number(process.env.VICE_PORT || 30227);
const bind = process.env.VICE_BIND || '0.0.0.0';
const dataDir = process.env.VICE_DATA_DIR || './data';
const publicHost = process.env.VICE_PUBLIC_HOST || '';
const maxClients = Number(process.env.VICE_MAX_CLIENTS || 128);
if (!Number.isInteger(port) || port < 1 || port > 65535 || !Number.isInteger(maxClients) || maxClients < 2 || maxClients > 4096)
  throw new Error('VICE_PORT or VICE_MAX_CLIENTS is invalid');

fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
const identityPath = path.join(dataDir, 'server-private.pem');
if (!fs.existsSync(identityPath)) {
  const pair = crypto.generateKeyPairSync('x25519');
  try { fs.writeFileSync(identityPath, pair.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600, flag: 'wx' }); }
  catch (e) { if (e.code !== 'EEXIST') throw e; }
}
const privateKey = crypto.createPrivateKey(fs.readFileSync(identityPath));
if (privateKey.asymmetricKeyType !== 'x25519') throw new Error('server-private.pem must be an X25519 private key');
const publicKey = rawPublicKey(privateKey).toString('hex');
fs.writeFileSync(path.join(dataDir, 'server-public.json'), JSON.stringify({ format: 'viceonline-experimental-v1', host: publicHost || null, port, publicKey }, null, 2) + '\n', { mode: 0o644 });

const socket = dgram.createSocket('udp4');
const clients = new Map();
const byEndpoint = new Map();
const rooms = new Map();
const cookieKey = crypto.randomBytes(32);
const ipRates = new Map();
const bannedIPs = new Map();
let maxSessions = Number(process.env.VICE_MAX_SESSIONS || 0);
const idleMs = 30_000;
const log = (...s) => console.log(new Date().toISOString(), ...s);

function ipv4(address) {
  const pieces = address.split('.');
  if (pieces.length !== 4 || pieces.some(p => !/^\d+$/.test(p) || Number(p) > 255)) throw new Error('IPv4 required');
  return Buffer.from(pieces.map(Number));
}
function endpoint(info) { return `${info.address}:${info.port}`; }
function sameInfo(a, b) { return a.address === b.address && a.port === b.port; }
function allowed(address) {
  const ban = bannedIPs.get(address);
  if (ban) {
    if (Date.now() < ban.expiresAt) return false;
    bannedIPs.delete(address);
  }
  const now = Date.now();
  let rate = ipRates.get(address);
  if (!rate) {
    if (ipRates.size >= 4096) return false;
    rate = { count: 0, at: now }; ipRates.set(address, rate);
  }
  if (now - rate.at >= 1000) { rate.count = 0; rate.at = now; }
  return ++rate.count <= 300;
}
function cookie(info, nonce, publicRaw, bucket) {
  return crypto.createHmac('sha256', cookieKey).update(endpoint(info)).update('\0').update(nonce).update(publicRaw).update(String(bucket)).digest().subarray(0, 16);
}
function cookieMatches(info, nonce, pub, value) {
  const bucket = Math.floor(Date.now() / 60_000);
  return [bucket, bucket - 1].some(b => crypto.timingSafeEqual(cookie(info, nonce, pub, b), value));
}
function randomId16() {
  for (let i = 0; i < 512; i++) { const id = crypto.randomInt(1, 65536); if (!clients.has(id)) return id; }
  throw new Error('Cannot allocate client ID');
}
function roomId() {
  for (let i = 0; i < 512; i++) { const id = crypto.randomInt(1, 1_000_000_000); if (!rooms.has(id)) return id; }
  throw new Error('Cannot allocate session ID');
}
function emit(info, data) { socket.send(data, info.port, info.address, err => { if (err) log('UDP send failed:', err.message); }); }
function send(client, type, body) {
  if (client.outCounter >= 0xfffffeff || body.length > 1176) return;
  const packet = seal(client.keys.serverToClient, type, client.id, ++client.outCounter, body, client.version);
  emit(client.info, packet);
}
function replyError(client, requestId, code) {
  const out = Buffer.alloc(4); out.writeUInt16LE(requestId, 0); out[2] = code;
  send(client, 0x1f, out);
}
function hello(packet, info) {
  if (packet.length !== 96 || (packet[1] !== 1 && packet[1] !== 2)) return;
  const nonce = packet.subarray(4, 8), pub = packet.subarray(8, 40), received = packet.subarray(40, 56);
  if (!cookieMatches(info, nonce, pub, received)) {
    const challenge = Buffer.alloc(24); header(2, 0, packet.readUInt32LE(4), packet[1]).copy(challenge);
    cookie(info, nonce, pub, Math.floor(Date.now() / 60_000)).copy(challenge, 8);
    emit(info, challenge); return;
  }
  const endpointKey = endpoint(info);
  let client = byEndpoint.get(endpointKey);
  if (client && (client.version !== packet[1] || !client.pub.equals(pub) || !client.helloNonce.equals(nonce))) {
    removeClient(client); client = undefined;
  }
  if (!client) {
    if (clients.size >= maxClients) return;
    let keys;
    try { keys = expandSharedSecret(privateKey, pub); } catch { return; }
    client = { id: randomId16(), version: packet[1], info: { ...info }, pub: Buffer.from(pub), helloNonce: Buffer.from(nonce), keys,
      outCounter: 0, replay: new ReplayWindow(), lastSeen: Date.now(), room: null, requests: new Map() };
    clients.set(client.id, client); byEndpoint.set(endpointKey, client);
    log('client connected; active clients:', clients.size);
  }
  client.lastSeen = Date.now();
  const ack = Buffer.alloc(16); nonce.copy(ack, 0); ipv4(info.address).copy(ack, 4); ack.writeUInt16LE(info.port, 8);
  send(client, 4, ack);
}
function sameSecret(a, b) { return a.length === b.length && crypto.timingSafeEqual(a, b); }
function passwordDigest(buffer) { return crypto.createHmac('sha256', cookieKey).update(buffer).digest(); }
function nickname(data) {
  const out = Buffer.alloc(24);
  for (let i = 0; i < 23 && i < data.length && data[i]; i++) out[i] = data[i] >= 32 && data[i] < 127 ? data[i] : 95;
  if (!out[0]) out.write('Player');
  return out;
}
function member(client, body, start) {
  return { client, id: client.id, localAddress: Buffer.from(body.subarray(start, start + 4)), localPort: body.readUInt16LE(start + 4),
    nick: nickname(body.subarray(start + 8, start + 32)), peerKey: Buffer.from(body.subarray(start + 48, start + 80)) };
}
function sendSuccess(client, requestId, room) {
  const body = Buffer.alloc(12); body.writeUInt16LE(requestId, 0); body.writeUInt32LE(room.id, 4); body.writeUInt16LE(client.id, 8);
  send(client, 0x16, body);
}
function rosterBody(room) {
  const members = [...room.members.values()];
  const body = Buffer.alloc(16 + members.length * 76);
  body.writeUInt32LE(room.id, 0); body.writeUInt16LE(room.version, 4);
  body.writeUInt16LE(room.host, 6); body.writeUInt16LE(room.epoch, 8); body[10] = members.length;
  for (let i = 0; i < members.length; i++) {
    const m = members[i], off = 16 + i * 76;
    body.writeUInt16LE(m.id, off); body[off + 4] = 1; // relay available
    body.writeUInt16LE(m.client.info.port, off + 6); ipv4(m.client.info.address).copy(body, off + 8);
    m.localAddress.copy(body, off + 12); body.writeUInt16LE(m.localPort, off + 16);
    m.nick.copy(body, off + 20); m.peerKey.copy(body, off + 44);
  }
  return body;
}
function broadcastRoster(room) {
  const body = rosterBody(room);
  for (const m of room.members.values()) send(m.client, 0x19, body);
}
function bumpVersion(room) { room.version = room.version % 65535 + 1; }
function remember(client, type, req, room) {
  if (client.requests.size >= 32) client.requests.delete(client.requests.keys().next().value);
  client.requests.set(`${type}:${req}`, room.id);
}
function createOrJoin(client, type, body) {
  const expected = type === 0x14 ? 88 : 92;
  if (body.length < expected) return;
  const req = body.readUInt16LE(0), retry = client.requests.get(`${type}:${req}`);
  if (retry !== undefined && client.room?.id === retry) { sendSuccess(client, req, client.room); broadcastRoster(client.room); return; }
  if (client.room) { replyError(client, req, 8); return; }
  const join = type === 0x15, layout = body.readUInt32LE(join ? 8 : 4), start = join ? 12 : 8;
  const password = body.subarray(start + 32, start + 48);
  const m = member(client, body, start);
  if (!password.some(Boolean) || !m.peerKey.some(Boolean)) { replyError(client, req, 13); return; }
  let room;
  if (join) {
    const sid = body.readUInt32LE(4);
    room = rooms.get(sid);
    if (!room || !sameSecret(passwordDigest(password), room.password)) { replyError(client, req, 4); return; }
    if (room.layout !== layout || room.protocolVersion !== client.version) { replyError(client, req, 6); return; }
    if (room.members.size >= room.maxPlayers) { replyError(client, req, 3); return; }
    bumpVersion(room);
  } else {
    if (maxSessions > 0 && rooms.size >= maxSessions) { replyError(client, req, 14); return; }
    room = { id: roomId(), host: client.id, epoch: 1, version: 1, protocolVersion: client.version, maxPlayers: client.version === 2 ? 32 : 2, layout, password: passwordDigest(password), members: new Map() };
    rooms.set(room.id, room);
  }
  room.members.set(client.id, m); client.room = room; remember(client, type, req, room);
  sendSuccess(client, req, room); broadcastRoster(room);
  log(join ? 'player joined a session; players:' : 'session created; players:', room.members.size);
}
function leaveRoom(client) {
  const room = client.room;
  if (!room) return;
  client.room = null; client.requests.clear(); room.members.delete(client.id);
  if (room.members.size === 0) { rooms.delete(room.id); return; }
  if (room.host === client.id) { room.host = room.members.keys().next().value; room.epoch = room.epoch % 65535 + 1; }
  bumpVersion(room); broadcastRoster(room);
}
function removeClient(client) {
  leaveRoom(client); clients.delete(client.id); byEndpoint.delete(endpoint(client.info));
  client.keys.clientToServer.fill(0); client.keys.serverToClient.fill(0);
}
function heartbeat(client, body) {
  if (body.length < 16 || body.length !== 16 + 4 * body[6]) return;
  const out = Buffer.alloc(8); body.copy(out, 0, 0, 4); out[6] = client.room ? 1 : 0;
  send(client, 0x11, out);
  if (client.room && body.readUInt16LE(4) !== client.room.version) broadcastRoster(client.room);
}
function relay(client, body) {
  if (!client.room || body.length < 28 || body.length > 1152) return;
  const to = client.room.members.get(body.readUInt16LE(0));
  if (!to || to.id === client.id) return;
  const out = Buffer.from(body); out.writeUInt16LE(client.id, 0);
  send(to.client, 0x1b, out);
}
function message(packet, info) {
  if (packet.length > 1200 || packet.length < 8 || !allowed(info.address)) return;
  if (packet[0] === 1) { hello(packet, info); return; }
  if (packet.length < 24 || (packet[1] !== 1 && packet[1] !== 2)) return;
  const client = clients.get(packet.readUInt16LE(2));
  if (!client || packet[1] !== client.version || !sameInfo(client.info, info)) return;
  const counter = packet.readUInt32LE(4);
  if (!client.replay.accepts(counter)) return;
  let body;
  try { body = open(client.keys.clientToServer, packet); } catch { return; }
  if (!client.replay.mark(counter)) return;
  client.lastSeen = Date.now();
  switch (packet[0]) {
    case 0x10: heartbeat(client, body); break;
    case 0x12: {
      if (body.length !== 8) break;
      const roomList = [...rooms.values()];
      const count = roomList.length;
      const entrySize = 10;
      const response = Buffer.alloc(8 + count * entrySize);
      body.copy(response, 0, 0, 2);
      response.writeUInt16LE(count, 2);
      for (let i = 0; i < count; i++) {
        const r = roomList[i], off = 4 + i * entrySize;
        response.writeUInt32LE(r.id, off);
        response.writeUInt16LE(r.members.size, off + 4);
        response.writeUInt16LE(r.maxPlayers, off + 6);
        response[off + 8] = r.protocolVersion;
      }
      send(client, 0x13, response);
      break;
    }
    case 0x14: case 0x15: createOrJoin(client, packet[0], body); break;
    case 0x17: {
      if (body.length !== 4) break;
      const response = Buffer.from(body); leaveRoom(client); send(client, 0x18, response); break;
    }
    case 0x1a: relay(client, body); break;
  }
}
socket.on('message', (packet, info) => {
  try { message(packet, info); } catch (e) { log('Discarded invalid message:', e.message); }
});
socket.on('error', e => { console.error('UDP server error:', e.message); process.exitCode = 1; socket.close(); });
socket.bind(port, bind, () => {
  log(`Experimental ViceOnline server listening on ${bind}:${port}/udp`);
  log(`Public key: ${publicKey}`);
  log('Public details saved to', path.join(dataDir, 'server-public.json'));
});
const cleanup = setInterval(() => {
  const now = Date.now();
  for (const c of clients.values()) if (now - c.lastSeen > idleMs) removeClient(c);
  for (const [ip, rate] of ipRates) if (now - rate.at > 60_000) ipRates.delete(ip);
  for (const [ip, ban] of bannedIPs) if (now >= ban.expiresAt) bannedIPs.delete(ip);
}, 5000);
cleanup.unref();

startAdmin({
  clients, rooms, bannedIPs, removeClient, leaveRoom,
  config: { port, publicKey },
  setMaxSessions(val) { maxSessions = val; },
});

function stop() { clearInterval(cleanup); socket.close(() => process.exit(0)); }
process.once('SIGINT', stop); process.once('SIGTERM', stop);
