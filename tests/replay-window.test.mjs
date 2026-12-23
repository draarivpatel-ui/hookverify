// A delivery must be remembered for as long as its signed timestamp is accepted.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verify, verifyAsync, MemoryReplayStore } from '../src/index.mjs';
import { SECRET, hexHmac } from './helpers.mjs';

const T = 1700000000;
const body = '{"a":1}';
const stripe = (time) => ({ 'stripe-signature': `t=${time},v1=${hexHmac(SECRET, `${time}.${body}`)}` });
const github = { 'x-hub-signature-256': `sha256=${hexHmac(SECRET, body)}` };
const at = (seconds) => () => (T + seconds) * 1000;
const attempt = (run) => { try { run(); return 'ok'; } catch (error) { return error.code; } };

test('replay window: a long tolerance keeps the key for the whole window', () => {
  const replayStore = new MemoryReplayStore();
  const send = (s) => attempt(() => verify('stripe', body, stripe(T), { secret: SECRET, toleranceSeconds: 3600, replayStore, now: at(s) }));
  assert.deepEqual([0, 600, 1200, 3600, 3601].map(send),
    ['ok', 'REPLAYED_DELIVERY', 'REPLAYED_DELIVERY', 'REPLAYED_DELIVERY', 'TIMESTAMP_OUT_OF_TOLERANCE']);
});

test('replay window: default settings with a sender clock that runs ahead', () => {
  const replayStore = new MemoryReplayStore();
  const send = (s) => attempt(() => verify('stripe', body, stripe(T + 300), { secret: SECRET, replayStore, now: at(s) }));
  assert.deepEqual([0, 600, 601].map(send), ['ok', 'REPLAYED_DELIVERY', 'TIMESTAMP_OUT_OF_TOLERANCE']);
});

test('replay window: a custom store is told how long to keep the key', async () => {
  const seen = [];
  const replayStore = { async checkAndRecord(...args) { seen.push(args.slice(1)); return true; } };
  await verifyAsync('stripe', body, stripe(T), { secret: SECRET, replayStore, now: at(0) });
  await verifyAsync('github', body, github, { secret: SECRET, replayStore, now: at(0) });
  assert.deepEqual(seen, [[T * 1000, (T + 300) * 1000], [T * 1000, undefined]]);
});

test('replay window: ttlSeconds still sets the minimum', () => {
  const store = new MemoryReplayStore({ ttlSeconds: 10 });
  assert.equal(store.checkAndRecord('k', 0, 5000), true);
  assert.equal(store.checkAndRecord('k', 9999), false);
  assert.equal(store.checkAndRecord('k', 10000), true);
});
