import path from 'node:path';
import express from 'express';
import { config, paths, ensureDataDirs } from './config.js';
import { log, errMsg } from './utils/logger.js';
import { HttpError } from './utils/http-error.js';
import { startCleanup } from './services/sign-service.js';
import { createWebRouter } from './routes/web.js';
import { createApiRouter } from './routes/api.js';

ensureDataDirs();
startCleanup();

const app = express();

app.set('view engine', 'ejs');
app.set('views', path.join(paths.root, 'views'));
app.disable('x-powered-by');

app.use(express.static(path.join(paths.root, 'public')));

app.use('/', createWebRouter());
app.use('/api', createApiRouter());

app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    res.status(404).json({ success: false, error: 'Not found' });
    return;
  }
  res.status(404).send('Not found');
});

app.use((err, req, res, _next) => {
  const status = err instanceof HttpError ? err.status : err.status && err.status >= 400 ? err.status : 500;
  if (status >= 500) {
    log.error(`Server: ${req.method} ${req.path}: ${errMsg(err)}`);
  }
  if (req.path.startsWith('/api/')) {
    res.status(status).json({ success: false, error: err.message || 'Internal server error' });
    return;
  }
  res.status(status).send(err.message || 'Internal server error');
});

app.listen(config.port, config.host, () => {
  log.info(`ApkSigner listening on http://localhost:${config.port}`);
});
