import { Router } from 'express';
import multer from 'multer';
import { config } from '../config.js';
import { signApkUpload, downloadJob } from '../services/sign-service.js';

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: config.maxApkSize, files: 3, fields: 10 },
});

function parseBool(value, fallback) {
  if (!value) return fallback;
  const v = value.toLowerCase().trim();
  if (['true', '1', 'yes', 'on'].includes(v)) return true;
  if (['false', '0', 'no', 'off'].includes(v)) return false;
  return fallback;
}

export function createApiRouter() {
  const router = Router();

  router.post('/sign', (req, res, next) => {
    upload.fields([
      { name: 'apk', maxCount: 1 },
      { name: 'key', maxCount: 1 },
      { name: 'cert', maxCount: 1 },
    ])(req, res, (err) => {
      if (err) {
        err.status = 400;
        err.message = err.code === 'LIMIT_FILE_SIZE' ? `APK is too large. The limit is ${config.maxApkSize / 1048576} MB.` : err.message;
        next(err);
        return;
      }
      try {
        const files = req.files || {};
        const body = req.body || {};
        res.json(
          signApkUpload({
            apkBuffer: files.apk?.[0]?.buffer ?? null,
            originalName: files.apk?.[0]?.originalname,
            schemes: {
              v1: parseBool(body.v1Enabled, true),
              v2: parseBool(body.v2Enabled, true),
              v3: parseBool(body.v3Enabled, true),
              v31: parseBool(body.v31Enabled, false),
            },
            alias: String(body.v1Alias || 'CERT'),
            keyBuffer: files.key?.[0]?.buffer ?? null,
            certBuffer: files.cert?.[0]?.buffer ?? null,
          }),
        );
      } catch (e) {
        next(e);
      }
    });
  });

  router.get('/sign/:id/download', (req, res, next) => {
    try {
      downloadJob(req, res);
    } catch (e) {
      next(e);
    }
  });

  return router;
}
