import assert from 'node:assert/strict';
import test from 'node:test';
import { redactSecrets, StreamRedactor } from './redactor';

test('redacts OpenAI, Anthropic, AWS, GitHub, Google keys cleanly', () => {
  const openai = ['sk', 'proj', 'TestSampleValue0000111122223333'].join('-');
  const anthropic = ['sk', 'ant', 'api03', 'TestSampleValue0000111122223333'].join('-');
  const awsId = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
  const gh = ['ghp', 'TestSampleValue1234567890abcdef'].join('_');
  const google = ['AIza', 'SyTestSampleKeyForUnitTest123456'].join('');

  const input = [openai, anthropic, awsId, gh, google].join('\n');
  const res = redactSecrets(input);

  assert.equal(res.redactedCount, 5);
  assert.ok(res.redacted.includes('[REDACTED:OPENAI_KEY]'));
  assert.ok(res.redacted.includes('[REDACTED:ANTHROPIC_KEY]'));
  assert.ok(res.redacted.includes('[REDACTED:AWS_ACCESS_KEY]'));
  assert.ok(res.redacted.includes('[REDACTED:GITHUB_TOKEN]'));
  assert.ok(res.redacted.includes('[REDACTED:GOOGLE_API_KEY]'));
  assert.equal(res.redacted.includes(openai), false);
  assert.equal(res.redacted.includes(anthropic), false);
  assert.equal(res.redacted.includes(awsId), false);
  assert.equal(res.redacted.includes(gh), false);
  assert.equal(res.redacted.includes(google), false);
});

test('redacts JWT, Bearer token, PEM private key, and .env assignments', () => {
  const jwt = [
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    'eyJzdWIiOiJ1bml0LXRlc3QiLCJpYXQiOjE3MDAwMDAwMDB9',
    'c2lnbmF0dXJlUGxhY2Vob2xkZXIxMjM0',
  ].join('.');
  const keyStart = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
  const keyEnd = ['-----END', 'PRIVATE KEY-----'].join(' ');

  const sample = [
    `Authorization: Bearer ${jwt}`,
    'DATABASE_URL=postgres://user:pass12345@localhost:5432/app',
    keyStart,
    'syntheticBodyDataForUnitTest0000==',
    keyEnd,
  ].join('\n');

  const res = redactSecrets(sample);
  assert.ok(res.redacted.includes('[REDACTED:JWT]'));
  assert.ok(res.redacted.includes('[REDACTED:ENV_SECRET]'));
  assert.ok(res.redacted.includes('[REDACTED:PRIVATE_KEY]'));
  assert.equal(res.redacted.includes('pass12345'), false);
});

test('respects enabledTypes filter and avoids double redaction', () => {
  const gh = ['ghp', 'FilterTestValue1234567890abcdef'].join('_');
  const first = redactSecrets(`token=${gh}`, { enabledTypes: ['GITHUB_TOKEN'] });
  assert.equal(first.redacted, 'token=[REDACTED:GITHUB_TOKEN]');

  const second = redactSecrets(first.redacted);
  assert.equal(second.redactedCount, 0);
  assert.equal(second.redacted, 'token=[REDACTED:GITHUB_TOKEN]');
});

test('StreamRedactor masks secrets split across chunk boundaries', () => {
  const gh = ['ghp', 'StreamChunkTest1234567890abcdef'].join('_');
  const stream = new StreamRedactor();
  const part1 = stream.push('header: ' + gh.slice(0, 12));
  const part2 = stream.push(gh.slice(12) + '\n');
  const tail = stream.flush();
  const combined = part1 + part2 + tail;

  assert.equal(combined.includes(gh), false);
  assert.ok(combined.includes('[REDACTED:GITHUB_TOKEN]'));
  assert.equal(stream.totalRedacted, 1);
});
