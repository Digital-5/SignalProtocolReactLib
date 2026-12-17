import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyBytes, verifySignature } from '../src/pqxdh';

function hasFields(
  value: unknown,
  ...fields: string[]
): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every(field => Object.hasOwn(value, field))
  );
}

function hex(value: unknown, field: string, bytes: number): string {
  if (
    typeof value !== 'string' ||
    value.length !== bytes * 2 ||
    !/^[0-9a-f]+$/.test(value)
  ) {
    throw new Error(`${field} must encode ${bytes} bytes as lowercase hex`);
  }
  return value;
}

function upload(value: unknown, key: string, signature: string) {
  if (!hasFields(value, key, signature)) {
    throw new Error(`Expected upload fields: ${key}, ${signature}`);
  }
  return {
    keyHex: hex(value[key], key, 1568),
    signature: hex(value[signature], signature, 64),
  };
}

function readFixture() {
  const path = join(__dirname, 'fixtures', 'kem-uploads-v1.json');
  const json = readFileSync(path, 'utf8');
  let fixture: unknown;
  try {
    fixture = JSON.parse(json);
  } catch {
    throw new Error('Invalid JSON in KEM upload fixture');
  }
  if (
    !hasFields(fixture, 'version', 'identityKey', 'registration', 'oneTime') ||
    fixture.version !== 1
  ) {
    throw new Error('Expected a version 1 KEM upload fixture');
  }
  return {
    identityKey: hex(fixture.identityKey, 'identityKey', 32),
    uploads: {
      registration: upload(fixture.registration, 'kemKey', 'keyKemSignature'),
      oneTime: upload(fixture.oneTime, 'oneTimeKemKey', 'oneTimeKemSignature'),
    },
  };
}

describe('KEM upload signatures', () => {
  const { identityKey, uploads } = readFixture();
  const cases: (keyof typeof uploads)[] = ['registration', 'oneTime'];

  it('uses distinct registration and one-time KEM keys', () => {
    expect(uploads.registration.keyHex !== uploads.oneTime.keyHex).toBe(true);
  });

  describe.each(cases)('%s', name => {
    const { keyHex, signature } = uploads[name];

    it('verifies the hex key via verifySignature', () => {
      expect(verifySignature(identityKey, keyHex, signature)).toBe(true);
    });

    it('verifies the independently decoded KEM bytes', () => {
      const bytes = Buffer.from(keyHex, 'hex');
      expect(verifyBytes(identityKey, bytes, signature)).toBe(true);
    });

    it('rejects the UTF-8 text of the hex key', () => {
      const text = Buffer.from(keyHex, 'utf8');
      expect(verifyBytes(identityKey, text, signature)).toBe(false);
    });
  });
});
