import assert from 'node:assert/strict';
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

let fixture: unknown;
try {
  fixture = jest.requireActual('./fixtures/kem-uploads-v1.json');
} catch (error) {
  throw error instanceof SyntaxError ? new Error('Invalid KEM JSON') : error;
}
const uploadFields = {
  registration: ['kemKey', 'keyKemSignature'],
  oneTime: ['oneTimeKemKey', 'oneTimeKemSignature'],
} satisfies Record<string, [string, string]>;
assert(has(fixture, 'version', 'identityKey', ...Object.keys(uploadFields)));
assert(fixture.version === 1, 'Expected version 1 KEM uploads');
const identity = hex(fixture, 'identityKey', 32);
const uploads = Object.entries(uploadFields).map(([name, [key, sig]]) => {
  const row = fixture[name];
  assert(has(row, key, sig), `Expected ${key} and ${sig}`);
  return { name, key: hex(row, key, 1568), sig: hex(row, sig, 64) };
});

it('uses distinct KEM keys', () =>
  expect(new Set(uploads.map(row => row.key)).size).toBe(uploads.length));
describe.each(uploads)('$name', ({ key, sig }) => {
  it('verifies the hex key via verifySignature', () =>
    expect(verifySignature(identity, key, sig)).toBe(true));
  it('verifies the independently decoded KEM bytes', () =>
    expect(verifyBytes(identity, Buffer.from(key, 'hex'), sig)).toBe(true));
  it('rejects the UTF-8 text of the hex key', () =>
    expect(verifyBytes(identity, Buffer.from(key, 'utf8'), sig)).toBe(false));
});
