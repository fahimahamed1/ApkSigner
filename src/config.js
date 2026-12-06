import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const paths = {
  root: ROOT_DIR,
  keystoreDir: path.join(ROOT_DIR, 'src', 'signer', 'keystore'),
  dataDir: path.join(ROOT_DIR, 'data'),
  tmpDir: path.join(ROOT_DIR, 'data', 'tmp'),
  outputDir: path.join(ROOT_DIR, 'data', 'output'),
};

export const config = {
  port: Number(process.env.PORT) || 3000,
  host: process.env.HOST || '0.0.0.0',
  maxApkSize: Number(process.env.MAX_APK_SIZE) || 100 * 1024 * 1024,
  maxKeySize: 100 * 1024,
  jobTtlMs: 30 * 60_000,
  cleanupIntervalMs: 10 * 60_000,
};

export function ensureDataDirs() {
  fs.mkdirSync(paths.tmpDir, { recursive: true });
  fs.mkdirSync(paths.outputDir, { recursive: true });
}
