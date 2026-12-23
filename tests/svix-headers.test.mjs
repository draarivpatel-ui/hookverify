// Svix sends svix-* header names by default, Standard Webhooks sends webhook-*.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { verify, MemoryReplayStore, standardWebhooks, svix } from '../src/index.mjs';
import { FIXED_NOW, clock, expectCode } from './helpers.mjs';

const key = Buffer.from('svix-test-secret');
const secret = `whsec_${key.toString('base64')}`;
const time = String(FIXED_NOW / 1000);
const headers = (prefix, id = 'msg_1') => ({
  [`${prefix}-id`]: id,
  [`${prefix}-timestamp`]: time,
  [`${prefix}-signature`]: `v1,${createHmac('sha256', key).update(`${id}.${time}.body`).digest('base64')}`,
});
const send = (provider, given, extra) => verify(provider, 'body', given, { secret, now: clock(), ...extra });

test('svix: the svix-* header names are accepted by every spelling of the provider', () => {
  for (const provider of ['svix', 'standard-webhooks', svix, standardWebhooks]) {
    assert.equal(send(provider, headers('svix')).provider, 'standard-webhooks');
    assert.equal(send(provider, new Headers(headers('webhook'))).valid, true);
  }
});

test('svix: renaming the headers does not make a delivery new', () => {
  const replayStore = new MemoryReplayStore();
  send('svix', headers('svix'), { replayStore });
  expectCode(() => send('svix', headers('webhook'), { replayStore }), 'REPLAYED_DELIVERY');
});

test('svix: the two header sets are never mixed', () => {
  const good = headers('svix');
  for (const name of Object.keys(good)) {
    const { [name]: value, ...rest } = good;
    expectCode(() => send('svix', rest), 'MISSING_HEADER');
    expectCode(() => send('svix', { ...rest, [name.replace('svix', 'webhook')]: value }), 'MISSING_HEADER');
  }
  expectCode(() => send('svix', { ...good, ...headers('webhook'), 'webhook-id': 'msg_2' }), 'SIGNATURE_MISMATCH');
  expectCode(() => send('svix', { ...good, 'svix-id': 'msg_2' }), 'SIGNATURE_MISMATCH');
  assert.equal(expectCode(() => send('svix', {}), 'MISSING_HEADER').details.header, 'webhook-id');
});
