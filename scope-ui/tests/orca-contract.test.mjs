// Read pinned installed program files only; never import its entry or contact a runtime.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync, openSync, readSync, closeSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { runInNewContext } from 'node:vm';

const asar = process.env.ORCA_ASAR_PATH;
test('installed Orca 1.4.282 pairing contract remains operator-owned', { skip: !asar }, async () => {
  const fd = openSync(asar, 'r');
  try {
    const header = Buffer.alloc(16); readSync(fd, header, 0, 16, 0);
    const bytes = Buffer.alloc(header.readUInt32LE(12)); readSync(fd, bytes, 0, bytes.length, 16);
    const index = JSON.parse(bytes.toString());
    const read = path => {
      let node = index;
      for (const part of path.split('/')) node = node.files[part];
      if (node.unpacked) return readFileSync(join(dirname(asar), 'app.asar.unpacked', path), 'utf8');
      const data = Buffer.alloc(node.size);
      readSync(fd, data, 0, data.length, 8 + header.readUInt32LE(4) + Number(node.offset));
      return data.toString();
    };
    assert.equal(JSON.parse(read('package.json')).version, '1.4.282');
    assert.match(read('LICENSE'), /MIT License/);
    assert.match(read('LICENSE'), /Copyright \(c\) 2026 Lovecast Inc\./);
    assert.match(read('out/mobile-web/index.html'), /<html/);
    assert.ok(read('out/shared/mobile-bridge/mobile-bridge-frame-bytes.js').length);
    assert.match(read('out/shared/remote-runtime/pairing/pairing-create-offer-contract.js'), /PAIRING_CREATE_OFFER_METHOD = 'pairing\.createOffer'/);
    const spec = read('out/cli/specs/pair.js');
    assert.match(spec, /orca pair \[--mobile \[--relay\]\]/);
    assert.match(spec, /first network pairing makes a loopback-only Orca listen on every interface/);
    assert.match(spec, /unused offer is reused until --rotate/);
    assert.match(spec, /Mobile pairing is LAN-only/);
    assert.match(spec, /Settings → Remote Orca Servers → Add Server/);
    const output = {}, calls = [], printed = [], fakeProcess = { env: {}, exitCode: 0 };
    const dependencies = {
      '../arguments/flags': { getOptionalStringFlag: (flags, key) => flags.get(key) },
      '../output/command-result-output': { printResult: response => printed.push(response.result.available) },
      '../runtime/connection/types': { RuntimeClientError: class extends Error { constructor(code, message) { super(message); this.code = code; } } },
      '../../shared/remote-runtime/pairing/pairing-offer-creator-capability': { PAIRING_OFFER_CREATOR_RUNTIME_CAPABILITY: 'fixture-capability' },
      '../../shared/remote-runtime/pairing/pairing-create-offer-contract': { PAIRING_CREATE_OFFER_METHOD: 'pairing.createOffer' },
    };
    runInNewContext(read('out/cli/server/pair.js'), { exports: output, process: fakeProcess,
      require: name => { assert.ok(name in dependencies, `unreviewed import: ${name}`); return dependencies[name]; } });
    assert.deepEqual(calls, [], 'loading the real handler must not make a request');
    const client = { call: async (method, params) => { calls.push({method, params: JSON.parse(JSON.stringify(params))}); return { result: { available: false } }; } };
    await output.PAIR_HANDLERS.pair({ client, flags: new Map([['mobile', true]]), json: false });
    assert.deepEqual(calls, [{ method: 'pairing.createOffer', params: { scope: 'mobile', relay: false, grantDesktopControl: false, rotate: false } }]);
    assert.deepEqual(printed, [false]);
    assert.equal(fakeProcess.exitCode, 1, 'unavailable pairing must fail');
    for (const flags of [new Map([['relay', true]]), new Map([['mobile', true], ['grant-desktop-control', true]])]) {
      await assert.rejects(output.PAIR_HANDLERS.pair({ client, flags, json: false }), /applies only/);
    }
    assert.equal(calls.length, 1, 'invalid combinations must not request an offer');
  } finally { closeSync(fd); }
});
