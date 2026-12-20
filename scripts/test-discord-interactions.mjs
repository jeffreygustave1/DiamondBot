import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createPrivateKey, sign } from 'node:crypto';

const base = process.env.DISCORD_TEST_BASE_URL ?? 'http://127.0.0.1:8787';
const keyPath = process.env.DISCORD_TEST_PRIVATE_KEY;
assert.ok(keyPath, 'DISCORD_TEST_PRIVATE_KEY must point to the temporary CI key');
const privateKey = createPrivateKey(readFileSync(keyPath));
const now = () => String(Math.floor(Date.now() / 1000));
async function send(payload, options = {}) {
  const body = JSON.stringify(payload);
  const timestamp = options.timestamp ?? now();
  const signature = options.signature ?? sign(null, Buffer.from(timestamp + body), privateKey).toString('hex');
  return fetch(base + '/api/discord/interactions', { method: 'POST', headers: { 'content-type': 'application/json', 'X-Signature-Ed25519': signature, 'X-Signature-Timestamp': timestamp }, body });
}

const ping = await send({ type: 1 });
assert.equal(ping.status, 200, 'signed PING must be accepted');
assert.deepEqual(await ping.json(), { type: 1 });
for (const [subcommand, expected] of [['help', 'DIAMOND commands'], ['status', 'DIAMOND API is responding'], ['website', 'Open DIAMOND']]) {
  const response = await send({ type: 2, data: { name: 'diamond', options: [{ name: subcommand, type: 1 }] } });
  assert.equal(response.status, 200, '/' + subcommand + ' must return an interaction response');
  const result = await response.json();
  assert.equal(result.type, 4);
  assert.equal(result.data.flags, 64, 'replies should be ephemeral');
  assert.ok(result.data.content.includes(expected), '/' + subcommand + ' response should include expected text');
}
const invalid = await send({ type: 1 }, { signature: '00'.repeat(64) });
assert.equal(invalid.status, 401, 'invalid signatures must be rejected');
const stale = await send({ type: 1 }, { timestamp: String(Math.floor(Date.now() / 1000) - 600) });
assert.equal(stale.status, 401, 'stale signed requests must be rejected');
console.log('Discord signature, PING, slash commands, ephemeral replies and replay-window checks passed.');