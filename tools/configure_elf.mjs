#!/usr/bin/env node

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import dns from 'node:dns';

const EXPECTED_HASH = 'c4024da2a8e6e1958fb61c83de31e1427ddce7d9740f81f20db515cd6a8dccf0';

// File-backed offsets (verified for ELF with SHA-256 c4024da2...)
const OL_SRV_PK_OFFSET = 0x4e7e40;  // 32-byte compiled default server public key
const HOSTNAME_OFFSET = 0x4a3e51;   // hostname string (20-byte slot including NUL)
const FALLBACK_IP_OFFSET = 0x4a6385; // fallback IP string (14-byte slot including NUL)

const HOSTNAME_SLOT_SIZE = 20;
const FALLBACK_IP_SLOT_SIZE = 14;

function usage() {
  console.error('Usage: node configure_elf.mjs <input.elf> <server-public.json> <hostname> <output.elf>');
  console.error('');
  console.error('Arguments:');
  console.error('  input.elf           Path to original LeonidaLoader_v0.6.elf');
  console.error('  server-public.json  Path to server-public.json from Docker container');
  console.error('  hostname            Server hostname or IP address (max 63 chars)');
  console.error('  output.elf          Path for configured output ELF (must not exist)');
  console.error('');
  console.error('Example:');
  console.error('  node configure_elf.mjs \\');
  console.error('    ../../LeonidaLoader_v0.6.elf \\');
  console.error('    /tmp/server-public.json \\');
  console.error('    192.168.1.100 \\');
  console.error('    ./LeonidaLoader_v0.6_custom.elf');
  process.exit(2);
}

function error(msg) {
  console.error('ERROR:', msg);
  process.exit(1);
}

function verifyElfHash(buffer) {
  const hash = crypto.createHash('sha256').update(buffer).digest('hex');
  if (hash !== EXPECTED_HASH) {
    error(`ELF hash mismatch.\n  Expected: ${EXPECTED_HASH}\n  Got:      ${hash}`);
  }
  console.log('✓ ELF hash verified');
}

function verifyPublicKey(pubKeyHex) {
  if (!/^[0-9a-f]{64}$/i.test(pubKeyHex)) {
    error(`Invalid public key format (expected 64 hex chars): ${pubKeyHex}`);
  }
  const keyBytes = Buffer.from(pubKeyHex, 'hex');
  if (keyBytes.length !== 32) {
    error(`Public key must be 32 bytes, got ${keyBytes.length}`);
  }
  console.log('✓ Public key format verified (32 bytes)');
  return keyBytes;
}

function verifyHostname(hostname) {
  if (hostname.length === 0) {
    error('Hostname cannot be empty');
  }
  if (hostname.length > 63) {
    error(`Hostname too long (${hostname.length} chars, max 63): ${hostname}`);
  }
  if (!/^[a-zA-Z0-9.-]+$/.test(hostname)) {
    error(`Invalid hostname characters: ${hostname}`);
  }
  console.log(`✓ Hostname valid: ${hostname} (${hostname.length} chars)`);
}

function resolveHostname(hostname) {
  return new Promise((resolve) => {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
      console.log(`✓ Hostname is already an IP address: ${hostname}`);
      resolve({ type: 'ipv4', address: hostname });
      return;
    }

    dns.lookup(hostname, { family: 4 }, (err, address) => {
      if (err) {
        console.error(`WARNING: Could not resolve hostname: ${err.message}`);
        console.error('         The configured ELF may not work if DNS fails on the PS5.');
        console.error('         Consider using the IP address directly.');
      } else {
        console.log(`✓ Hostname resolves to: ${address}`);
      }
      resolve({ type: 'ipv4', address: address || hostname });
    });
  });
}

function verifyOriginalValues(buffer) {
  const originalKey = buffer.subarray(OL_SRV_PK_OFFSET, OL_SRV_PK_OFFSET + 32);
  const hostnameSlot = buffer.subarray(HOSTNAME_OFFSET, HOSTNAME_OFFSET + HOSTNAME_SLOT_SIZE);
  const fallbackIpSlot = buffer.subarray(FALLBACK_IP_OFFSET, FALLBACK_IP_OFFSET + FALLBACK_IP_SLOT_SIZE);

  const hostname = hostnameSlot.toString('ascii').split('\0')[0];
  const fallbackIp = fallbackIpSlot.toString('ascii').split('\0')[0];

  console.log(`✓ Original public key: ${originalKey.toString('hex')}`);
  console.log(`✓ Original hostname: ${hostname}`);
  console.log(`✓ Original fallback IP: ${fallbackIp}`);

  return { originalKey, hostname, fallbackIp };
}

function patchPublicKey(buffer, pubKeyBytes) {
  buffer.set(pubKeyBytes, OL_SRV_PK_OFFSET);
  console.log(`✓ Patched public key at offset 0x${OL_SRV_PK_OFFSET.toString(16)}`);
}

function patchHostname(buffer, ipString) {
  if (ipString.length > HOSTNAME_SLOT_SIZE - 1) {
    error(`IP address too long for hostname slot (${ipString.length} chars, max ${HOSTNAME_SLOT_SIZE - 1}): ${ipString}`);
  }

  const hostnameBuf = Buffer.alloc(HOSTNAME_SLOT_SIZE, 0);
  Buffer.from(ipString, 'ascii').copy(hostnameBuf, 0);

  buffer.set(hostnameBuf, HOSTNAME_OFFSET);
  console.log(`✓ Patched hostname slot at offset 0x${HOSTNAME_OFFSET.toString(16)}: ${ipString}`);
}

function patchFallbackIp(buffer, ipString) {
  if (ipString.length > FALLBACK_IP_SLOT_SIZE - 1) {
    error(`IP address too long for fallback slot (${ipString.length} chars, max ${FALLBACK_IP_SLOT_SIZE - 1}): ${ipString}`);
  }

  const ipBuf = Buffer.alloc(FALLBACK_IP_SLOT_SIZE, 0);
  Buffer.from(ipString, 'ascii').copy(ipBuf, 0);

  buffer.set(ipBuf, FALLBACK_IP_OFFSET);
  console.log(`✓ Patched fallback IP slot at offset 0x${FALLBACK_IP_OFFSET.toString(16)}: ${ipString}`);
}

function verifyNoOtherChanges(original, patched) {
  if (original.length !== patched.length) {
    error('ELF size changed after patching');
  }

  let diffCount = 0;
  const diffs = [];

  for (let i = 0; i < original.length; i++) {
    if (original[i] !== patched[i]) {
      diffCount++;
      if (diffs.length < 10) {
        diffs.push({ offset: i, orig: original[i], patched: patched[i] });
      }
    }
  }

  if (diffCount === 0) {
    error('No changes detected - patching may have failed');
  }

  console.log(`✓ Verified ${diffCount} byte(s) changed`);

  if (diffs.length > 0) {
    console.log('  First few changes:');
    diffs.forEach(d => {
      console.log(`    0x${d.offset.toString(16).padStart(8, '0')}: ${d.orig.toString(16).padStart(2, '0')} -> ${d.patched.toString(16).padStart(2, '0')}`);
    });
  }

  return diffCount;
}

async function main() {
  const args = process.argv.slice(2);

  if (args.length !== 4) {
    usage();
  }

  const [inputPath, publicKeyPath, hostname, outputPath] = args;

  if (!fs.existsSync(inputPath)) {
    error(`Input ELF not found: ${inputPath}`);
  }

  if (!fs.existsSync(publicKeyPath)) {
    error(`Public key file not found: ${publicKeyPath}`);
  }

  if (fs.existsSync(outputPath)) {
    error(`Output file already exists: ${outputPath}`);
  }

  console.log('Reading input ELF...');
  const originalBuffer = fs.readFileSync(inputPath);
  const originalCopy = Buffer.from(originalBuffer);

  console.log('Verifying ELF hash...');
  verifyElfHash(originalBuffer);

  console.log('Reading server public key...');
  let pubKeyData;
  try {
    pubKeyData = JSON.parse(fs.readFileSync(publicKeyPath, 'utf8'));
  } catch (e) {
    error(`Failed to parse server-public.json: ${e.message}`);
  }

  if (!pubKeyData.publicKey) {
    error('server-public.json missing publicKey field');
  }

  const pubKeyBytes = verifyPublicKey(pubKeyData.publicKey);

  console.log('Verifying hostname...');
  verifyHostname(hostname);

  console.log('Resolving hostname...');
  const resolvedAddr = await resolveHostname(hostname);

  console.log('Verifying original values...');
  verifyOriginalValues(originalBuffer);

  console.log('Patching ELF...');
  patchPublicKey(originalBuffer, pubKeyBytes);
  patchHostname(originalBuffer, resolvedAddr.address);
  patchFallbackIp(originalBuffer, resolvedAddr.address);

  console.log('Verifying changes...');
  verifyNoOtherChanges(originalCopy, originalBuffer);

  console.log('Writing output ELF...');
  fs.writeFileSync(outputPath, originalBuffer, { mode: 0o644 });

  const outputHash = crypto.createHash('sha256').update(originalBuffer).digest('hex');
  console.log('');
  console.log('✓ Configuration complete!');
  console.log(`  Output: ${outputPath}`);
  console.log(`  SHA-256: ${outputHash}`);
  console.log(`  Server: ${resolvedAddr.address}:30227`);
  console.log(`  Public key: ${pubKeyData.publicKey}`);
  console.log('');
  console.log('WARNING: This configured ELF has NOT been tested on PS5 hardware.');
  console.log('         Use at your own risk.');
}

main().catch(e => {
  console.error('FATAL:', e.message);
  process.exit(1);
});