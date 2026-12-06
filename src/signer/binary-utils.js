export function concat(parts) {
  return Buffer.concat(parts);
}

export function uint32LE(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value >>> 0, 0);
  return b;
}

export function uint64LE(value) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(value, 0);
  return b;
}

export function lenPrefixed(data) {
  return concat([uint32LE(data.length), Buffer.from(data)]);
}

export function lenPrefixed64(data) {
  return concat([uint64LE(BigInt(data.length)), Buffer.from(data)]);
}

export class BinaryWriter {
  #chunks = [];

  push(buf) {
    this.#chunks.push(Buffer.from(buf));
  }

  pushUint32(value) {
    this.push(uint32LE(value));
  }

  pushUint64(value) {
    this.push(uint64LE(value));
  }

  pushLenPrefixed(data) {
    this.push(lenPrefixed(data));
  }

  toBuffer() {
    return Buffer.concat(this.#chunks);
  }

  get length() {
    return this.#chunks.reduce((sum, c) => sum + c.length, 0);
  }
}

export const APK_SIG_BLOCK_MAGIC = Buffer.from('APK Sig Block 42', 'latin1');
if (APK_SIG_BLOCK_MAGIC.length !== 16) {
  throw new Error('APK Signing Block magic must be 16 bytes');
}

export const APK_SIGNATURE_SCHEME_V2_ID = 0x7109871a;
export const APK_SIGNATURE_SCHEME_V3_ID = 0xf05368c0;
export const APK_SIGNATURE_SCHEME_V31_ID = 0x1b93ad61;

export const SIG_ALG_RSA_PSS_SHA256 = 0x0101;
export const SIG_ALG_RSA_PKCS1_SHA256 = 0x0103;

export const SIG_ALGORITHMS = [SIG_ALG_RSA_PSS_SHA256, SIG_ALG_RSA_PKCS1_SHA256];

export const ALG_DIGEST_TYPE = {
  [SIG_ALG_RSA_PSS_SHA256]: 'sha256',
  [SIG_ALG_RSA_PKCS1_SHA256]: 'sha256',
};
