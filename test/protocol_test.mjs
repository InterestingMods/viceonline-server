import dgram from 'node:dgram';
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);

const HOST = '127.0.0.1';
const PORT = Number(process.env.TEST_PORT || 30227);
const SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const CHAN = Buffer.from('LO1-srv-chan', 'ascii');

const TEST_PORT = Number(process.env.TEST_PORT || 30227);
const USE_DOCKER = !process.env.TEST_PORT;

function getServerPubRaw() {
  if (USE_DOCKER) {
    const json = JSON.parse(execSync('docker exec viceonline-server cat /data/server-public.json', { encoding: 'utf8' }));
    return Buffer.from(json.publicKey, 'hex');
  }
  const dataDir = process.env.TEST_DATA_DIR || './data';
  const json = JSON.parse(require('node:fs').readFileSync(dataDir + '/server-public.json', 'utf8'));
  return Buffer.from(json.publicKey, 'hex');
}

const SERVER_PUB_RAW = getServerPubRaw();

function rawPub(key) {
  const pub = key.type === 'public' ? key : crypto.createPublicKey(key);
  const der = pub.export({ format: 'der', type: 'spki' });
  return der.subarray(12);
}

function expand(priv, peerRaw) {
  const peer = crypto.createPublicKey({ key: Buffer.concat([SPKI, peerRaw]), format: 'der', type: 'spki' });
  const shared = crypto.diffieHellman({ privateKey: priv, publicKey: peer });
  const iv = Buffer.alloc(16); CHAN.copy(iv, 4);
  const c = crypto.createCipheriv('chacha20', shared, iv);
  const block = Buffer.concat([c.update(Buffer.alloc(64)), c.final()]);
  return { c2s: block.subarray(0, 32), s2c: block.subarray(32, 64) };
}

function hdr(type, id, ctr, ver = 1) {
  const b = Buffer.alloc(8); b[0] = type; b[1] = ver;
  b.writeUInt16LE(id, 2); b.writeUInt32LE(ctr, 4); return b;
}

function nce(ctr) { const b = Buffer.alloc(12); b.writeUInt32LE(ctr, 4); return b; }

function seal(key, type, id, ctr, body, ver = 1) {
  const h = hdr(type, id, ctr, ver);
  const c = crypto.createCipheriv('chacha20-poly1305', key, nce(ctr), { authTagLength: 16 });
  c.setAAD(h, { plaintextLength: body.length });
  return Buffer.concat([h, c.update(body), c.final(), c.getAuthTag()]);
}

function open(key, pkt) {
  if (pkt.length < 24 || (pkt[1] !== 1 && pkt[1] !== 2)) throw new Error('bad frame');
  const ctr = pkt.readUInt32LE(4);
  const body = pkt.subarray(8, -16);
  const d = crypto.createDecipheriv('chacha20-poly1305', key, nce(ctr), { authTagLength: 16 });
  d.setAAD(pkt.subarray(0, 8), { plaintextLength: body.length });
  d.setAuthTag(pkt.subarray(-16));
  return Buffer.concat([d.update(body), d.final()]);
}

function padPassword(str) {
  const b = Buffer.alloc(16);
  Buffer.from(str, 'ascii').copy(b, 0, 0, Math.min(str.length, 16));
  return b;
}

class Client {
  constructor(version = 1) {
    this.priv = crypto.generateKeyPairSync('x25519').privateKey;
    this.pubRaw = rawPub(this.priv);
    this.nonce = crypto.randomBytes(4);
    this.id = 0; this.keys = null; this.outCtr = 0;
    this.version = version;
    this.sock = dgram.createSocket('udp4');
    this.bufs = [];
    this.sock.on('message', (d, r) => this.bufs.push(d));
  }
  bind() { return new Promise(r => this.sock.bind(0, '127.0.0.1', r)); }
  send(type, body, id) {
    const pkt = seal(this.keys.c2s, type, id || this.id, ++this.outCtr, body, this.version);
    this.sock.send(pkt, PORT, HOST);
  }
  async recv(timeout = 3000) {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      if (this.bufs.length) return this.bufs.shift();
      await new Promise(r => setTimeout(r, 50));
    }
    throw new Error('recv timeout');
  }
  async drain(timeout = 500) {
    const start = Date.now(); const out = [];
    while (Date.now() - start < timeout) {
      if (this.bufs.length) out.push(this.bufs.shift());
      else await new Promise(r => setTimeout(r, 50));
    }
    return out;
  }
  async handshake() {
    const h = Buffer.alloc(96);
    h[0] = 1; h[1] = this.version;
    this.nonce.copy(h, 4); this.pubRaw.copy(h, 8);
    this.sock.send(h, PORT, HOST);
    const challenge = await this.recv();
    if (challenge[0] !== 2) throw new Error('expected challenge, got type ' + challenge[0]);
    if (challenge[1] !== this.version) throw new Error('challenge version mismatch: expected ' + this.version + ', got ' + challenge[1]);
    const cookie = challenge.subarray(8, 24);
    const h2 = Buffer.alloc(96);
    h2[0] = 1; h2[1] = this.version;
    this.nonce.copy(h2, 4); this.pubRaw.copy(h2, 8); cookie.copy(h2, 40);
    this.sock.send(h2, PORT, HOST);
    const ack = await this.recv();
    if (ack[0] !== 4) throw new Error('expected ACK, got type ' + ack[0]);
    if (ack[1] !== this.version) throw new Error('ACK version mismatch: expected ' + this.version + ', got ' + ack[1]);
    this.id = ack.readUInt16LE(2);
    this.keys = expand(this.priv, SERVER_PUB_RAW);
    return this.id;
  }
  async recvDecrypted(timeout = 3000) {
    const pkt = await this.recv(timeout);
    if (pkt[0] === 2) return { type: pkt[0], body: null, raw: pkt };
    const body = open(this.keys.s2c, pkt);
    return { type: pkt[0], body, id: pkt.readUInt16LE(2), ctr: pkt.readUInt32LE(4) };
  }
  close() { this.sock.close(); }
}

function createBody(reqId, layout, password, localAddr, localPort, nick, peerKey) {
  const b = Buffer.alloc(88);
  b.writeUInt16LE(reqId, 0);
  b.writeUInt32LE(layout, 4);
  Buffer.from(localAddr.split('.').map(Number)).copy(b, 8);
  b.writeUInt16LE(localPort, 12);
  Buffer.from(nick, 'ascii').copy(b, 16, 0, Math.min(nick.length, 23));
  password.copy(b, 40, 0, Math.min(password.length, 16));
  peerKey.copy(b, 56);
  return b;
}

function joinBody(reqId, sessionId, layout, password, localAddr, localPort, nick, peerKey) {
  const b = Buffer.alloc(92);
  b.writeUInt16LE(reqId, 0);
  b.writeUInt32LE(sessionId, 4);
  b.writeUInt32LE(layout, 8);
  Buffer.from(localAddr.split('.').map(Number)).copy(b, 12);
  b.writeUInt16LE(localPort, 16);
  Buffer.from(nick, 'ascii').copy(b, 20, 0, Math.min(nick.length, 23));
  password.copy(b, 44, 0, Math.min(password.length, 16));
  peerKey.copy(b, 60);
  return b;
}

let passed = 0, failed = 0;
function ok(name) { passed++; console.log('PASS:', name); }
function fail(name, err) { failed++; console.log('FAIL:', name, '-', err.message || err); }

async function testHandshake() {
  const c = new Client();
  await c.bind();
  const id = await c.handshake();
  if (typeof id !== 'number' || id < 1) throw new Error('bad client id');
  ok('1. Handshake: cookie challenge + encrypted ACK');
  c.close();
}

async function testCreateSession() {
  const c = new Client();
  await c.bind();
  await c.handshake();
  const peerKey = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const pw = padPassword('pass1234');
  const body = createBody(1, 0, pw, '192.168.1.100', 5000, 'Alice', peerKey);
  c.send(0x14, body);
  const success = await c.recvDecrypted();
  if (success.type !== 0x16) throw new Error('expected 0x16, got 0x' + success.type.toString(16));
  const roomId = success.body.readUInt32LE(4);
  const roster = await c.recvDecrypted();
  if (roster.type !== 0x19) throw new Error('expected 0x19, got 0x' + roster.type.toString(16));
  const memberCount = roster.body[10];
  if (memberCount !== 1) throw new Error('expected 1 member, got ' + memberCount);
  ok('2. Create session: got success + roster with 1 member');
  c.close();
  return { client: c, roomId, peerKey };
}

async function testJoinSession() {
  const host = new Client();
  await host.bind();
  await host.handshake();
  const hostPeerKey = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hostPw = padPassword('pass1234');
  const hostBody = createBody(1, 0, hostPw, '192.168.1.100', 5000, 'Alice', hostPeerKey);
  host.send(0x14, hostBody);
  const hostSuccess = await host.recvDecrypted();
  const roomId = hostSuccess.body.readUInt32LE(4);
  await host.recvDecrypted();

  const guest = new Client();
  await guest.bind();
  await guest.handshake();
  const guestPeerKey = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const guestPw = padPassword('pass1234');
  const guestBody = joinBody(2, roomId, 0, guestPw, '192.168.1.200', 6000, 'Bob', guestPeerKey);
  guest.send(0x15, guestBody);
  const guestSuccess = await guest.recvDecrypted();
  if (guestSuccess.type !== 0x16) throw new Error('guest expected 0x16, got 0x' + guestSuccess.type.toString(16));
  const hostRoster = await host.recvDecrypted();
  if (hostRoster.type !== 0x19) throw new Error('host expected roster, got 0x' + hostRoster.type.toString(16));
  if (hostRoster.body[10] !== 2) throw new Error('expected 2 members, got ' + hostRoster.body[10]);
  const guestRoster = await guest.recvDecrypted();
  if (guestRoster.type !== 0x19) throw new Error('guest expected roster');
  ok('3. Join session: guest joined, both got roster with 2 members');
  host.close(); guest.close();
  return { roomId, password: guestPw };
}

async function testBothReceiveRoster() {
  const host = new Client();
  await host.bind(); await host.handshake();
  const hp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hpw = padPassword('pw123456789012');
  host.send(0x14, createBody(1, 0, hpw, '10.0.0.1', 5000, 'Host', hp));
  const hs = await host.recvDecrypted();
  const roomId = hs.body.readUInt32LE(4);
  await host.recvDecrypted();

  const guest = new Client();
  await guest.bind(); await guest.handshake();
  const gp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const gpw = padPassword('pw123456789012');
  guest.send(0x15, joinBody(2, roomId, 0, gpw, '10.0.0.2', 6000, 'Guest', gp));
  const gs = await guest.recvDecrypted();
  const hr = await host.recvDecrypted();
  const gr = await guest.recvDecrypted();
  if (hr.type !== 0x19 || gr.type !== 0x19) throw new Error('roster missing');
  if (hr.body[10] !== 2 || gr.body[10] !== 2) throw new Error('member count wrong');
  ok('4. Both clients received correct session + roster');
  host.close(); guest.close();
}

async function testWrongPassword() {
  const host = new Client();
  await host.bind(); await host.handshake();
  const hp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hpw = padPassword('correct');
  host.send(0x14, createBody(1, 0, hpw, '10.0.0.1', 5000, 'H', hp));
  const hs = await host.recvDecrypted();
  const roomId = hs.body.readUInt32LE(4);
  await host.recvDecrypted();

  const guest = new Client();
  await guest.bind(); await guest.handshake();
  const gp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const wrongPw = padPassword('wrong!');
  guest.send(0x15, joinBody(2, roomId, 0, wrongPw, '10.0.0.2', 6000, 'G', gp));
  const err = await guest.recvDecrypted();
  if (err.type !== 0x1f) throw new Error('expected error 0x1f, got 0x' + err.type.toString(16));
  const code = err.body[2];
  if (code !== 4) throw new Error('expected error code 4 (wrong password), got ' + code);
  ok('5. Wrong password rejected with error code 4');
  host.close(); guest.close();
}

async function testFullSession() {
  const host = new Client();
  await host.bind(); await host.handshake();
  const hp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hpw = padPassword('pw123456789012');
  host.send(0x14, createBody(1, 0, hpw, '10.0.0.1', 5000, 'H', hp));
  const hs = await host.recvDecrypted();
  const roomId = hs.body.readUInt32LE(4);
  await host.recvDecrypted();

  const g1 = new Client();
  await g1.bind(); await g1.handshake();
  const g1p = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const g1pw = padPassword('pw123456789012');
  g1.send(0x15, joinBody(2, roomId, 0, g1pw, '10.0.0.2', 6000, 'G1', g1p));
  await g1.recvDecrypted();
  await host.recvDecrypted();

  const g2 = new Client();
  await g2.bind(); await g2.handshake();
  const g2p = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const g2pw = padPassword('pw123456789012');
  g2.send(0x15, joinBody(3, roomId, 0, g2pw, '10.0.0.3', 7000, 'G2', g2p));
  const err = await g2.recvDecrypted();
  if (err.type !== 0x1f) throw new Error('expected error, got 0x' + err.type.toString(16));
  if (err.body[2] !== 3) throw new Error('expected error code 3 (full), got ' + err.body[2]);
  ok('6. Third player rejected with error code 3 (session full)');
  host.close(); g1.close(); g2.close();
}

async function testReplayRejected() {
  const c = new Client();
  await c.bind(); await c.handshake();
  const peerKey = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const pw = padPassword('pw123456789012');
  const body = createBody(1, 0, pw, '10.0.0.1', 5000, 'H', peerKey);
  c.send(0x14, body);
  await c.recvDecrypted();
  await c.recvDecrypted();

  const replay = seal(c.keys.c2s, 0x14, c.id, c.outCtr, body, c.version);
  c.sock.send(replay, PORT, HOST);
  const resp = await c.recv(2000).catch(() => null);
  if (resp) {
    const t = resp[0];
    if (t === 0x16 || t === 0x19) throw new Error('replay was accepted!');
  }
  ok('7. Replayed packet rejected (no duplicate success/roster)');
  c.close();
}

async function testRelayForwarding() {
  const host = new Client();
  await host.bind(); await host.handshake();
  const hp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hpw = padPassword('pw123456789012');
  host.send(0x14, createBody(1, 0, hpw, '10.0.0.1', 5000, 'Host', hp));
  const hs = await host.recvDecrypted();
  const roomId = hs.body.readUInt32LE(4);
  await host.recvDecrypted();

  const guest = new Client();
  await guest.bind(); await guest.handshake();
  const gp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const gpw = padPassword('pw123456789012');
  guest.send(0x15, joinBody(2, roomId, 0, gpw, '10.0.0.2', 6000, 'G', gp));
  await guest.recvDecrypted();
  const guestRoster = await guest.recvDecrypted();
  await host.recvDecrypted();

  let targetId = 0;
  for (let i = 0; i < guestRoster.body[10]; i++) {
    const off = 16 + i * 76;
    const mid = guestRoster.body.readUInt16LE(off);
    if (mid !== host.id) { targetId = mid; break; }
  }
  if (!targetId) throw new Error('could not find guest client ID in roster');

  const relayBody = Buffer.alloc(32);
  relayBody.writeUInt16LE(targetId, 0);
  relayBody.write('hello from host', 2);
  host.send(0x1a, relayBody);

  const relayed = await guest.recvDecrypted(3000);
  if (relayed.type !== 0x1b) throw new Error('expected 0x1b, got 0x' + relayed.type.toString(16));
  const senderId = relayed.body.readUInt16LE(0);
  if (senderId !== host.id) throw new Error('sender id mismatch');
  ok('8. Relay forwarding: host->guest relay delivered');
  host.close(); guest.close();
}

async function testCrossSessionRelayBlocked() {
  const h1 = new Client();
  await h1.bind(); await h1.handshake();
  const p1 = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const p1w = padPassword('pw123456789012');
  h1.send(0x14, createBody(1, 0, p1w, '10.0.0.1', 5000, 'H1', p1));
  const s1 = await h1.recvDecrypted();
  const r1 = s1.body.readUInt32LE(4);
  await h1.recvDecrypted();

  const h2 = new Client();
  await h2.bind(); await h2.handshake();
  const p2 = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const p2w = padPassword('pw987654321098');
  h2.send(0x14, createBody(1, 0, p2w, '10.0.1.1', 5000, 'H2', p2));
  const s2 = await h2.recvDecrypted();
  await h2.recvDecrypted();

  const g1 = new Client();
  await g1.bind(); await g1.handshake();
  const gp1 = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const gp1w = padPassword('pw123456789012');
  g1.send(0x15, joinBody(2, r1, 0, gp1w, '10.0.0.2', 6000, 'G1', gp1));
  await g1.recvDecrypted(); await h1.recvDecrypted(); await g1.recvDecrypted();

  const relayBody = Buffer.alloc(32);
  relayBody.writeUInt16LE(g1.id, 0);
  relayBody.write('cross-session', 2);
  h2.send(0x1a, relayBody);

  const resp = await g1.recv(1500).catch(() => null);
  if (resp) {
    const t = resp[0];
    if (t === 0x1b) throw new Error('cross-session relay was delivered!');
  }
  ok('9. Cross-session relay blocked (no delivery to wrong session)');
  h1.close(); h2.close(); g1.close();
}

async function testV2Handshake() {
  const c = new Client(2);
  await c.bind();
  const id = await c.handshake();
  if (typeof id !== 'number' || id < 1) throw new Error('bad client id');
  ok('10. V2 handshake: cookie challenge + ACK with version byte 2');
  c.close();
}

async function testV2CreateAndJoinSession() {
  const host = new Client(2);
  await host.bind(); await host.handshake();
  const hp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hpw = padPassword('v2pass12345678');
  host.send(0x14, createBody(1, 0, hpw, '10.0.0.1', 5000, 'V2Host', hp));
  const hs = await host.recvDecrypted();
  if (hs.type !== 0x16) throw new Error('expected 0x16, got 0x' + hs.type.toString(16));
  const roomId = hs.body.readUInt32LE(4);
  const hr = await host.recvDecrypted();
  if (hr.type !== 0x19 || hr.body[10] !== 1) throw new Error('host roster wrong');

  const guest = new Client(2);
  await guest.bind(); await guest.handshake();
  const gp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const gpw = padPassword('v2pass12345678');
  guest.send(0x15, joinBody(2, roomId, 0, gpw, '10.0.0.2', 6000, 'V2Guest', gp));
  const gs = await guest.recvDecrypted();
  if (gs.type !== 0x16) throw new Error('guest expected 0x16');
  const hostRoster = await host.recvDecrypted();
  const guestRoster = await guest.recvDecrypted();
  if (hostRoster.body[10] !== 2 || guestRoster.body[10] !== 2) throw new Error('member count wrong');
  ok('11. V2 create + join session: both v2 players in same room');
  host.close(); guest.close();
}

async function testMixedVersionJoinRejected() {
  const host = new Client(1);
  await host.bind(); await host.handshake();
  const hp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hpw = padPassword('mixed-test-pw123');
  host.send(0x14, createBody(1, 0, hpw, '10.0.0.1', 5000, 'V1Host', hp));
  const hs = await host.recvDecrypted();
  const roomId = hs.body.readUInt32LE(4);
  await host.recvDecrypted();

  const v2guest = new Client(2);
  await v2guest.bind(); await v2guest.handshake();
  const gp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const gpw = padPassword('mixed-test-pw123');
  v2guest.send(0x15, joinBody(2, roomId, 0, gpw, '10.0.0.2', 6000, 'V2Guest', gp));
  const err = await v2guest.recvDecrypted();
  if (err.type !== 0x1f) throw new Error('expected error 0x1f, got 0x' + err.type.toString(16));
  if (err.body[2] !== 6) throw new Error('expected error code 6 (layout/version mismatch), got ' + err.body[2]);
  ok('12. Mixed-version join rejected: v2 client cannot join v1 room');
  host.close(); v2guest.close();
}

async function testV2RelayForwarding() {
  const host = new Client(2);
  await host.bind(); await host.handshake();
  const hp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const hpw = padPassword('v2relay-pw1234');
  host.send(0x14, createBody(1, 0, hpw, '10.0.0.1', 5000, 'V2Host', hp));
  const hs = await host.recvDecrypted();
  const roomId = hs.body.readUInt32LE(4);
  await host.recvDecrypted();

  const guest = new Client(2);
  await guest.bind(); await guest.handshake();
  const gp = rawPub(crypto.generateKeyPairSync('x25519').publicKey);
  const gpw = padPassword('v2relay-pw1234');
  guest.send(0x15, joinBody(2, roomId, 0, gpw, '10.0.0.2', 6000, 'V2Guest', gp));
  await guest.recvDecrypted();
  const guestRoster = await guest.recvDecrypted();
  await host.recvDecrypted();

  let targetId = 0;
  for (let i = 0; i < guestRoster.body[10]; i++) {
    const off = 16 + i * 76;
    const mid = guestRoster.body.readUInt16LE(off);
    if (mid !== host.id) { targetId = mid; break; }
  }
  if (!targetId) throw new Error('could not find peer client ID in roster');

  const relayBody = Buffer.alloc(32);
  relayBody.writeUInt16LE(targetId, 0);
  relayBody.write('v2 relay test', 2);
  host.send(0x1a, relayBody);

  const relayed = await guest.recvDecrypted(3000);
  if (relayed.type !== 0x1b) throw new Error('expected 0x1b, got 0x' + relayed.type.toString(16));
  if (relayed.body.readUInt16LE(0) !== host.id) throw new Error('sender id mismatch');
  ok('13. V2 relay forwarding: v2 host -> v2 guest relay delivered');
  host.close(); guest.close();
}

async function run() {
  const tests = [
    ['V1: Handshake', testHandshake],
    ['V1: Create session', testCreateSession],
    ['V1: Join session', testJoinSession],
    ['V1: Both receive roster', testBothReceiveRoster],
    ['V1: Wrong password', testWrongPassword],
    ['V1: Full session', testFullSession],
    ['V1: Replay rejected', testReplayRejected],
    ['V1: Relay forwarding', testRelayForwarding],
    ['V1: Cross-session relay', testCrossSessionRelayBlocked],
    ['V2: Handshake', testV2Handshake],
    ['V2: Create + join', testV2CreateAndJoinSession],
    ['Mixed: version reject', testMixedVersionJoinRejected],
    ['V2: Relay', testV2RelayForwarding],
  ];
  for (const [name, fn] of tests) {
    try { await fn(); } catch (e) { fail(name, e); }
  }
  console.log('\nResults:', passed, 'passed,', failed, 'failed');
  process.exit(failed > 0 ? 1 : 0);
}

run();