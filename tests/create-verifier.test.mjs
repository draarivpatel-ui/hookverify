import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVerifier, MemoryReplayStore } from '../src/index.mjs';
import { SECRET, FIXED_NOW, clock, ed25519Fixture, hexHmac } from './helpers.mjs';

const github = (key) => ({ 'x-hub-signature-256': `sha256=${hexHmac(key, 'body')}` });
const attempt = (run) => { try { run(); return 'ok'; } catch (error) { return error.code; } };

test('createVerifier: a secret for one call replaces the default secrets', () => {
  const send = (defaults, key, override) => attempt(() => createVerifier(defaults).verify('github', 'body', github(key), override));
  for (const defaults of [{ secrets: ['shared'] }, { secret: 'shared' }]) {
    for (const override of [{ secret: 'tenant' }, { secrets: ['tenant'] }]) {
      assert.deepEqual([send(defaults, 'shared', override), send(defaults, 'tenant', override)], ['SIGNATURE_MISMATCH', 'ok']);
    }
    assert.equal(send(defaults, 'shared'), 'ok');
  }
  const [a, b] = [ed25519Fixture(), ed25519Fixture()];
  const discord = (signer, override) => attempt(() => createVerifier({ publicKey: a.publicKeyHex, now: clock() })
    .verify('discord', 'body', { 'x-signature-ed25519': signer.signPayload('body'), 'x-signature-timestamp': '1700000000' }, override));
  assert.deepEqual([discord(a), discord(b)], ['ok', 'SIGNATURE_MISMATCH']);
  for (const override of [{ secret: b.publicKeyHex }, { secrets: [b.publicKeyHex] }, { publicKey: b.publicKeyHex }]) {
    assert.deepEqual([discord(a, override), discord(b, override)], ['SIGNATURE_MISMATCH', 'ok']);
  }
});

test('createVerifier: an undefined override keeps the default', () => {
  const T = FIXED_NOW / 1000;
  const stripe = (time) => ({ 'stripe-signature': `t=${time},v1=${hexHmac(SECRET, `${time}.body`)}` });
  const verifier = createVerifier({ secret: SECRET, toleranceSeconds: 30, replayStore: new MemoryReplayStore(), now: clock() });
  const send = (time, options) => attempt(() => verifier.verify('stripe', 'body', stripe(time), options));
  assert.deepEqual([send(T, {}), send(T, { replayStore: undefined })], ['ok', 'REPLAYED_DELIVERY']);
  assert.equal(send(T - 100, { toleranceSeconds: undefined }), 'TIMESTAMP_OUT_OF_TOLERANCE');
  assert.equal(send(T - 1, { secret: undefined, secrets: undefined }), 'INVALID_SECRET');
  assert.equal(send(T - 2, { secret: undefined }), 'INVALID_SECRET');
});
