import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyBytes, verifySignature } from '../src/pqxdh';

function has(obj: unknown, ...keys: string[]): obj is Record<string, unknown> {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  const names = Object.keys(obj);
  return names.length === keys.length && keys.every(key => names.includes(key));
}

function hex(row: Record<string, unknown>, key: string, bytes: number) {
  const re = new RegExp(`^[0-9a-f]{${bytes * 2}}$`);
  assert(typeof row[key] === 'string' && re.test(row[key]), `Bad ${key} hex`);
  return row[key];
}

function upload(row: unknown, key: string, sig: string) {
  assert(has(row, key, sig), `Expected ${key} and ${sig}`);
  return { key: hex(row, key, 1568), sig: hex(row, sig, 64) };
}

const json = readFileSync(`${__dirname}/fixtures/kem-uploads-v1.json`, 'utf8');
let fixture: unknown;
try {
  fixture = JSON.parse(json);
} catch {
  throw new Error('Invalid JSON in KEM upload fixture');
}
assert(has(fixture, 'version', 'identityKey', 'registration', 'oneTime'));
assert(fixture.version === 1, 'Expected version 1 KEM uploads');
const identity = hex(fixture, 'identityKey', 32);
const registration = upload(fixture.registration, 'kemKey', 'keyKemSignature');
const oneTime = upload(fixture.oneTime, 'oneTimeKemKey', 'oneTimeKemSignature');

it('uses distinct registration and one-time KEM keys', () =>
  expect(registration.key !== oneTime.key).toBe(true));
for (const [name, { key, sig }] of Object.entries({ registration, oneTime })) {
  it(`${name} verifies the hex key via verifySignature`, () =>
    expect(verifySignature(identity, key, sig)).toBe(true));
  it(`${name} verifies the independently decoded KEM bytes`, () =>
    expect(verifyBytes(identity, Buffer.from(key, 'hex'), sig)).toBe(true));
  it(`${name} rejects the UTF-8 text of the hex key`, () =>
    expect(verifyBytes(identity, Buffer.from(key, 'utf8'), sig)).toBe(false));
}
