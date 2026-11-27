import { createRequire } from 'module';

const require = createRequire(import.meta.url);
let cachedApp = null;

function getApp() {
  if (!cachedApp) {
    const loaded = require('../dist/server.cjs');
    cachedApp = loaded && loaded.default ? loaded.default : loaded;
  }
  return cachedApp;
}

export default function handler(req, res) {
  try {
    const app = getApp();
    return app(req, res);
  } catch (err) {
    console.error('[Vercel Serverless] Initialization error:', err);
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify({
        success: false,
        error: {
          code: 'SERVERLESS_INIT_ERROR',
          message: err && err.message ? err.message : 'Server initialization failed',
        },
      })
    );
  }
}
