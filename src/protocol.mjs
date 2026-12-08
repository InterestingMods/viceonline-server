import crypto from 'node:crypto';

// Observed in LeonidaLoader_v0.6.elf. All multi-byte protocol integers are LE;
// IPv4 address fields are the four network-order octets, not LE integers.
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const CHANNEL_NONCE = Buffer.from('LO1-srv-chan', 'ascii');

export function rawPublicKey(key) {
  const der = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' });
  if (der.length !== 44 || !der.subarray(0, 12).equals(X25519_SPKI_PREFIX)) throw new Error('Expected an X25519 identity');
  return der.subarray(12);
}

export function expandSharedSecret(privateKey, peerRaw) {
  if (peerRaw.length !== 32) throw new Error('Invalid X25519 public key');
  const peer = crypto.createPublicKey({ key: Buffer.concat([X25519_SPKI_PREFIX, peerRaw]), format: 'der', type: 'spki' });
  const shared = crypto.diffieHellman({ privateKey, publicKey: peer });
  const iv = Buffer.alloc(16);
  CHANNEL_NONCE.copy(iv, 4);
  const cipher = crypto.createCipheriv('chacha20', shared, iv);
  const block = Buffer.concat([cipher.update(Buffer.alloc(64)), cipher.final()]);
  shared.fill(0);
  return { clientToServer: block.subarray(0, 32), serverToClient: block.subarray(32, 64) };
}

export function header(type, id, counter, version = 1) {
  const out = Buffer.alloc(8);
  out[0] = type; out[1] = version;
  out.writeUInt16LE(id, 2); out.writeUInt32LE(counter, 4);
  return out;
}

function nonce(counter) {
  const out = Buffer.alloc(12);
  out.writeUInt32LE(counter, 4);
  return out;
}

export function seal(key, type, id, counter, body, version = 1) {
  const h = header(type, id, counter, version);
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce(counter), { authTagLength: 16 });
  cipher.setAAD(h, { plaintextLength: body.length });
  const encrypted = Buffer.concat([cipher.update(body), cipher.final()]);
  return Buffer.concat([h, encrypted, cipher.getAuthTag()]);
}

export function open(key, packet) {
  if (packet.length < 24 || (packet[1] !== 1 && packet[1] !== 2)) throw new Error('Invalid frame');
  const counter = packet.readUInt32LE(4);
  if (!counter) throw new Error('Invalid counter');
  const body = packet.subarray(8, -16);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, nonce(counter), { authTagLength: 16 });
  decipher.setAAD(packet.subarray(0, 8), { plaintextLength: body.length });
  decipher.setAuthTag(packet.subarray(-16));
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

export class ReplayWindow {
  highest = 0;
  seen = 0n;
  accepts(counter) {
    if (!counter) return false;
    if (counter > this.highest) return true;
    const distance = this.highest - counter;
    return distance < 64 && (this.seen & (1n << BigInt(distance))) === 0n;
  }
  mark(counter) {
    if (!this.accepts(counter)) return false;
    if (counter > this.highest) {
      const distance = counter - this.highest;
      this.seen = distance >= 64 ? 1n : ((this.seen << BigInt(distance)) | 1n) & ((1n << 64n) - 1n);
      this.highest = counter;
    } else this.seen |= 1n << BigInt(this.highest - counter);
    return true;
  }
}
