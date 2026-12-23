import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verify, MemoryReplayStore } from '../src/index.mjs';
import { SECRET, SECRET_2, clock, hexHmac } from './helpers.mjs';

test('rotation: moving a secret in the list does not reopen an old delivery', () => {
  const replayStore = new MemoryReplayStore();
  const headers = { 'x-hub-signature-256': `sha256=${hexHmac(SECRET, 'body')}` };
  const send = (secrets) => verify('github', 'body', headers, { secrets, replayStore, now: clock() });
  const first = send([SECRET]);
  assert.throws(() => send([SECRET_2, SECRET]), { code: 'REPLAYED_DELIVERY' });
  assert.throws(() => send([SECRET_2, 'third', SECRET]), { code: 'REPLAYED_DELIVERY' });
  const fresh = verify('github', 'body', headers, { secrets: [SECRET_2, SECRET], now: clock() });
  assert.deepEqual([fresh.secretIndex, fresh.replayKey], [1, first.replayKey]);
});
