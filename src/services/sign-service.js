import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import AdmZip from 'adm-zip';
import { paths, config, ensureDataDirs } from '../config.js';
import { log, errMsg } from '../utils/logger.js';
import { HttpError } from '../utils/http-error.js';
import { sanitizeFileName, parseRangeHeader } from '../utils/net.js';
import { signApk, validateAlias } from '../signer/index.js';
import { loadKeypairFromPem } from '../signer/keystore.js';

const jobs = new Map();
const ZIP_LOCAL_HEADER_MAGIC = 0x04034b50;
const SIGNATURE_ENTRY_PATTERN = /^META-INF\/.+\.(SF|RSA|DSA|EC|MF)$/i;

export function signApkUpload({ apkBuffer, originalName, schemes, alias, keyBuffer, certBuffer }) {
  if (!apkBuffer) throw new HttpError(400, 'APK file is required');
  if (apkBuffer.length < 4 || apkBuffer.readUInt32LE(0) !== ZIP_LOCAL_HEADER_MAGIC) {
    throw new HttpError(400, 'This file is not a valid APK.');
  }

  const enabled = ['v1', 'v2', 'v3', 'v31'].filter((key) => schemes[key]);
  if (enabled.length === 0) throw new HttpError(400, 'Select at least one signing scheme.');

  try {
    validateAlias(alias);
  } catch (err) {
    throw new HttpError(400, errMsg(err));
  }

  let keypair = null;
  if (keyBuffer || certBuffer) {
    if (!keyBuffer || !certBuffer) {
      throw new HttpError(400, 'Upload the private key and certificate together.');
    }
    if (keyBuffer.length > config.maxKeySize || certBuffer.length > config.maxKeySize) {
      throw new HttpError(400, 'PEM files must be 100KB or smaller.');
    }
    try {
      keypair = loadKeypairFromPem(keyBuffer.toString('utf-8'), certBuffer.toString('utf-8'));
    } catch (err) {
      throw new HttpError(400, `Invalid keystore: ${errMsg(err)}`);
    }
  }

  ensureDataDirs();
  const id = crypto.randomUUID();
  const workDir = path.join(paths.tmpDir, id);
  fs.mkdirSync(workDir, { recursive: true });
  const apkPath = path.join(workDir, 'unsigned.apk');
  fs.writeFileSync(apkPath, apkBuffer);

  const zip = new AdmZip(apkPath);
  const existing = zip.getEntries().filter((e) => SIGNATURE_ENTRY_PATTERN.test(e.entryName));
  for (const e of existing) zip.deleteFile(e.entryName);
  if (existing.length > 0) log.info(`Removed ${existing.length} old signature entries`);
  zip.writeZip(apkPath);

  signApk(apkPath, paths.keystoreDir, {
    v1Enabled: schemes.v1,
    v2Enabled: schemes.v2,
    v3Enabled: schemes.v3,
    v31Enabled: schemes.v31,
    v1Alias: alias,
    keypair: keypair ?? undefined,
  });

  const outPath = path.join(paths.outputDir, `${id}.apk`);
  fs.copyFileSync(apkPath, outPath);
  fs.rmSync(workDir, { recursive: true, force: true });

  const sha256 = crypto.createHash('sha256').update(fs.readFileSync(outPath)).digest('hex');
  const size = fs.statSync(outPath).size;
  const base = sanitizeFileName(path.basename(originalName || 'app.apk').replace(/\.apk$/i, ''));
  const job = {
    id,
    fileName: `${base}-signed.apk`,
    size,
    sha256,
    schemes,
    keystore: keypair ? 'custom' : 'bundled',
    createdAt: Date.now(),
    path: outPath,
  };
  jobs.set(id, job);
  log.info(`Signed ${job.fileName} (${(size / 1048576).toFixed(2)} MB, ${job.keystore} key, ${enabled.join(' ')})`);

  return {
    success: true,
    data: {
      id: job.id,
      fileName: job.fileName,
      size: job.size,
      sha256: job.sha256,
      schemes: job.schemes,
      keystore: job.keystore,
    },
  };
}

export function downloadJob(req, res) {
  const job = jobs.get(req.params.id);
  if (!job) throw new HttpError(404, 'Signed APK not found. It may have expired.');

  const resolvedPath = path.resolve(job.path);
  const outputRoot = path.resolve(paths.outputDir);
  if (!resolvedPath.startsWith(outputRoot + path.sep)) {
    throw new HttpError(500, 'Output file path is invalid.');
  }
  let stat;
  try {
    stat = fs.statSync(resolvedPath);
  } catch {
    jobs.delete(job.id);
    throw new HttpError(404, 'Signed APK file is missing.');
  }
  const size = stat.size;
  const etag = `"${job.sha256}"`;
  if (req.headers['if-none-match'] === etag) {
    res.status(304).end();
    return;
  }

  res.setHeader('Content-Type', 'application/vnd.android.package-archive');
  const asciiName = job.fileName.replace(/[^\x20-\x7E]/g, '_');
  const utf8Name = encodeURIComponent(job.fileName);
  res.setHeader('Content-Disposition', `attachment; filename="${asciiName}"; filename*=UTF-8''${utf8Name}`);
  res.setHeader('Accept-Ranges', 'bytes');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('ETag', etag);

  const rangeHeader = req.headers.range;
  if (rangeHeader) {
    const range = parseRangeHeader(Array.isArray(rangeHeader) ? rangeHeader[0] : rangeHeader, size);
    if (!range) {
      res.status(416).setHeader('Content-Range', `bytes */${size}`);
      res.end();
      return;
    }
    res.status(206);
    res.setHeader('Content-Range', `bytes ${range.start}-${range.end}/${size}`);
    res.setHeader('Content-Length', range.end - range.start + 1);
    fs.createReadStream(resolvedPath, { start: range.start, end: range.end }).pipe(res);
    return;
  }
  res.setHeader('Content-Length', size);
  fs.createReadStream(resolvedPath).pipe(res);
}

export function sweepStaleFiles() {
  for (const dir of [paths.tmpDir, paths.outputDir]) {
    try {
      for (const name of fs.readdirSync(dir)) {
        fs.rmSync(path.join(dir, name), { recursive: true, force: true });
      }
    } catch {}
  }
}

export function startCleanup() {
  sweepStaleFiles();
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [id, job] of jobs) {
      if (now - job.createdAt > config.jobTtlMs) {
        try {
          fs.rmSync(job.path, { force: true });
        } catch {}
        jobs.delete(id);
        log.info(`Removed expired job ${id.slice(0, 8)}`);
      }
    }
  }, config.cleanupIntervalMs);
  timer.unref();
}
