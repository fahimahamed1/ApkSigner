import { Router } from 'express';
import { config } from '../config.js';

export function createWebRouter() {
  const router = Router();

  router.get('/', (_req, res) => {
    res.render('index', {
      defaults: {
        v1Enabled: true,
        v2Enabled: true,
        v3Enabled: true,
        v31Enabled: false,
        v1Alias: 'CERT',
      },
      maxApkSize: config.maxApkSize,
    });
  });

  return router;
}
