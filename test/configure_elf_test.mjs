#!/usr/bin/env node

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { execSync } from 'node:child_process';

const TOOL_PATH = path.join(import.meta.dirname, '..', 'tools', 'configure_elf.mjs');
const ORIGINAL_ELF = path.join(import.meta.dirname, '..', '..', '..', 'LeonidaLoader_v0.6.elf');
const TEST_DIR = path.join(import.meta.dirname, 'tmp');

let passed = 0, failed = 0;

function ok(name) {
  passed++;
  console.log('PASS:', name);
}

function fail(name, err) {
  failed++;
  console.log('FAIL:', name, '-', err.message || err);
}

function setup() {
  if (!fs.existsSync(TEST_DIR)) {
    fs.mkdirSync(TEST_DIR, { recursive: true });
  }

  const pubKeyJson = {
    format: 'viceonline-experimental-v1',
    host: null,
    port: 30227,
    publicKey: 'edf513d724128d9cb28a44a3abe9b97e866fb3989b304fedc3c7f584714e577d'
  };

  const pubKeyPath = path.join(TEST_DIR, 'server-public.json');
  fs.writeFileSync(pubKeyPath, JSON.stringify(pubKeyJson, null, 2));

  return pubKeyPath;
}

function cleanup() {
  if (fs.existsSync(TEST_DIR)) {
    fs.rmSync(TEST_DIR, { recursive: true, force: true });
  }
}

function runTool(inputElf, pubKeyPath, hostname, outputElf) {
  const cmd = `node "${TOOL_PATH}" "${inputElf}" "${pubKeyPath}" "${hostname}" "${outputElf}"`;
  return execSync(cmd, { encoding: 'utf8', stdio: 'pipe' });
}

function testCorrectConfiguration() {
  const pubKeyPath = setup();
  const outputElf = path.join(TEST_DIR, 'test_correct.elf');

  try {
    const output = runTool(ORIGINAL_ELF, pubKeyPath, '192.168.1.100', outputElf);

    if (!fs.existsSync(outputElf)) {
      throw new Error('Output ELF not created');
    }

    const original = fs.readFileSync(ORIGINAL_ELF);
    const patched = fs.readFileSync(outputElf);

    if (original.length !== patched.length) {
      throw new Error('ELF size changed');
    }

    let diffCount = 0;
    for (let i = 0; i < original.length; i++) {
      if (original[i] !== patched[i]) diffCount++;
    }

    if (diffCount === 0) {
      throw new Error('No changes detected');
    }

    if (diffCount > 100) {
      throw new Error(`Too many changes: ${diffCount} bytes (expected ~37)`);
    }

    ok('Correct configuration: ELF patched successfully');
  } catch (e) {
    fail('Correct configuration', e);
  } finally {
    if (fs.existsSync(outputElf)) fs.unlinkSync(outputElf);
  }
}

function testOriginalUnchanged() {
  const pubKeyPath = setup();
  const outputElf = path.join(TEST_DIR, 'test_original.elf');

  try {
    const originalHash = crypto.createHash('sha256').update(fs.readFileSync(ORIGINAL_ELF)).digest('hex');

    runTool(ORIGINAL_ELF, pubKeyPath, '10.0.0.1', outputElf);

    const afterHash = crypto.createHash('sha256').update(fs.readFileSync(ORIGINAL_ELF)).digest('hex');

    if (originalHash !== afterHash) {
      throw new Error('Original ELF was modified!');
    }

    ok('Original unchanged: input ELF not modified');
  } catch (e) {
    fail('Original unchanged', e);
  } finally {
    if (fs.existsSync(outputElf)) fs.unlinkSync(outputElf);
  }
}

function testInvalidElfHash() {
  const pubKeyPath = setup();
  const fakeElf = path.join(TEST_DIR, 'fake.elf');
  const outputElf = path.join(TEST_DIR, 'test_badhash.elf');

  try {
    fs.writeFileSync(fakeElf, Buffer.alloc(1024, 0x42));

    let errorMessage = '';
    try {
      runTool(fakeElf, pubKeyPath, '192.168.1.1', outputElf);
    } catch (e) {
      errorMessage = e.stderr || e.message;
    }

    if (!errorMessage.includes('Unknown ELF') && !errorMessage.includes('hash mismatch')) {
      throw new Error('Should reject ELF with wrong hash');
    }

    if (fs.existsSync(outputElf)) {
      throw new Error('Should not create output on hash mismatch');
    }

    ok('Invalid ELF hash: rejected with error message');
  } catch (e) {
    fail('Invalid ELF hash', e);
  } finally {
    if (fs.existsSync(fakeElf)) fs.unlinkSync(fakeElf);
    if (fs.existsSync(outputElf)) fs.unlinkSync(outputElf);
  }
}

function testInvalidPublicKey() {
  const badPubKeyPath = path.join(TEST_DIR, 'bad_key.json');
  const outputElf = path.join(TEST_DIR, 'test_badkey.elf');

  try {
    const badKeyJson = {
      format: 'viceonline-experimental-v1',
      publicKey: 'invalid_key_not_hex'
    };
    fs.writeFileSync(badPubKeyPath, JSON.stringify(badKeyJson));

    let errorMessage = '';
    try {
      runTool(ORIGINAL_ELF, badPubKeyPath, '192.168.1.1', outputElf);
    } catch (e) {
      errorMessage = e.stderr || e.message;
    }

    if (!errorMessage.includes('Invalid public key')) {
      throw new Error('Should reject invalid public key');
    }

    if (fs.existsSync(outputElf)) {
      throw new Error('Should not create output on invalid key');
    }

    ok('Invalid public key: rejected with error message');
  } catch (e) {
    fail('Invalid public key', e);
  } finally {
    if (fs.existsSync(badPubKeyPath)) fs.unlinkSync(badPubKeyPath);
    if (fs.existsSync(outputElf)) fs.unlinkSync(outputElf);
  }
}

function testHostnameTooLong() {
  const pubKeyPath = setup();
  const outputElf = path.join(TEST_DIR, 'test_longhost.elf');

  try {
    const longHostname = 'a'.repeat(64);

    let errorMessage = '';
    try {
      runTool(ORIGINAL_ELF, pubKeyPath, longHostname, outputElf);
    } catch (e) {
      errorMessage = e.stderr || e.message;
    }

    if (!errorMessage.includes('too long')) {
      throw new Error('Should reject hostname over 63 chars');
    }

    if (fs.existsSync(outputElf)) {
      throw new Error('Should not create output on long hostname');
    }

    ok('Hostname too long: rejected with error message');
  } catch (e) {
    fail('Hostname too long', e);
  } finally {
    if (fs.existsSync(outputElf)) fs.unlinkSync(outputElf);
  }
}

function testNoChangesOutsideIntendedLocations() {
  const pubKeyPath = setup();
  const outputElf = path.join(TEST_DIR, 'test_locations.elf');

  try {
    runTool(ORIGINAL_ELF, pubKeyPath, '192.168.1.100', outputElf);

    const original = fs.readFileSync(ORIGINAL_ELF);
    const patched = fs.readFileSync(outputElf);

    const pubKeyOffset = 0x4e7e40;
    const hostnameOffset = 0x4a3e51;
    const fallbackIpOffset = 0x4a6385;

    let unexpectedChanges = 0;

    for (let i = 0; i < original.length; i++) {
      if (original[i] !== patched[i]) {
        const inPubKeyRegion = i >= pubKeyOffset && i < pubKeyOffset + 32;
        const inHostnameRegion = i >= hostnameOffset && i < hostnameOffset + 20;
        const inFallbackIpRegion = i >= fallbackIpOffset && i < fallbackIpOffset + 14;

        if (!inPubKeyRegion && !inHostnameRegion && !inFallbackIpRegion) {
          unexpectedChanges++;
        }
      }
    }

    if (unexpectedChanges > 0) {
      throw new Error(`Found ${unexpectedChanges} unexpected changes outside intended regions`);
    }

    ok('No changes outside intended locations: verified');
  } catch (e) {
    fail('No changes outside intended locations', e);
  } finally {
    if (fs.existsSync(outputElf)) fs.unlinkSync(outputElf);
  }
}

function testOutputFileExists() {
  const pubKeyPath = setup();
  const existingOutput = path.join(TEST_DIR, 'existing.elf');
  const outputElf = path.join(TEST_DIR, 'test_exists.elf');

  try {
    fs.writeFileSync(existingOutput, 'dummy');

    let errorMessage = '';
    try {
      runTool(ORIGINAL_ELF, pubKeyPath, '192.168.1.1', existingOutput);
    } catch (e) {
      errorMessage = e.stderr || e.message;
    }

    if (!errorMessage.includes('already exists')) {
      throw new Error('Should reject when output file exists');
    }

    ok('Output file exists: rejected with error message');
  } catch (e) {
    fail('Output file exists', e);
  } finally {
    if (fs.existsSync(existingOutput)) fs.unlinkSync(existingOutput);
    if (fs.existsSync(outputElf)) fs.unlinkSync(outputElf);
  }
}

function run() {
  console.log('Running configure_elf.mjs tests...\n');

  testCorrectConfiguration();
  testOriginalUnchanged();
  testInvalidElfHash();
  testInvalidPublicKey();
  testHostnameTooLong();
  testNoChangesOutsideIntendedLocations();
  testOutputFileExists();

  console.log(`\nResults: ${passed} passed, ${failed} failed`);

  cleanup();

  process.exit(failed > 0 ? 1 : 0);
}

run();