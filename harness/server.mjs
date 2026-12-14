/**
 * UI harness for the Key Relay page — a local stand-in for the Harness web
 * client, so the real client.js can be opened, clicked and screenshotted in a
 * browser without touching the app's authenticated session.
 *
 * It serves:
 *   /harness.html              the shell (React from the UMD builds, then client.js)
 *   /client.js                 the real browser half from the package root
 *   /api/keyrelay/op           the real Host op handler with a fake credential store
 *   /p/<platform>/…            a stand-in platform API for the test button
 *
 * Run: node harness/server.mjs   (prints its URL, then stays up)
 */
import http from 'node:http'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { __testing as R } from '../index.js'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..')
const VENDOR = path.join(root, 'node_modules')

class FakeCredentials {
  constructor() {
    this.records = new Map()
  }
  snapshot(record) {
    return record === undefined ? undefined : JSON.parse(JSON.stringify(record))
  }
  async readRecord(key) {
    return this.snapshot(this.records.get(String(key)))
  }
  async describeRecord(key) {
    const record = this.records.get(String(key))
    return { configured: record !== undefined, kind: record?.kind, writable: true }
  }
  async listRecords() {
    return [...this.records.keys()].map((key) => ({ key, kind: this.records.get(key).kind }))
  }
  async modifyRecord(key, mutate) {
    const next = await mutate(this.snapshot(this.records.get(String(key))))
    if (next !== undefined) this.records.set(String(key), JSON.parse(JSON.stringify(next)))
    return next
  }
  async deleteRecord(key) {
    this.records.delete(String(key))
  }
}

const credentials = new FakeCredentials()
const ctx = {
  get(name) {
    if (name === 'credentials') return credentials
    return undefined
  },
  effect(fn) {
    const dispose = fn()
    return typeof dispose === 'function' ? dispose : () => {}
  },
  tools: { register: () => () => {} },
}

const PORT = Number(process.env.HARNESS_PORT || 4789)
const origin = `http://127.0.0.1:${PORT}`

// Point every platform at this harness instead of the real internet, and give
// each one a cheap probe the test button can actually reach.
for (const preset of R.PRESETS) {
  preset.baseUrl = `${origin}/p/${preset.id}`
  preset.methods = ['GET']
  preset.paths = ['/']
  preset.headers = {}
  preset.test = { method: 'GET', path: '/echo' }
  preset.asksWrites = false
}

const HTML = `<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><title>Key Relay harness</title>
<style>
  :root{
    --dsw-alias-bg-base:#ffffff;
    --dsw-alias-bg-layer-1:#fbfbfc;
    --dsw-alias-bg-layer-2:#f2f3f5;
    --dsw-alias-bg-overlay:#ffffff;
    --dsw-alias-border-l1:#e7e9ed;
    --dsw-alias-border-l2:#d5d8de;
    --dsw-alias-brand-primary:#247bbf;
    --dsw-alias-label-primary:#1b1f26;
    --dsw-alias-label-secondary:#6b7280;
    --dsw-alias-state-error-primary:#cf4a3e;
    --dsw-alias-state-success-primary:#1f9d55;
    --dsw-alias-state-warn-primary:#d99518;
    --dsw-alias-state-idle-primary:#b8bec8;
  }
  html,body,#root{height:100%;margin:0;background:var(--dsw-alias-bg-base);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB",sans-serif}
</style>
<script>
  if (location.search.includes('dark')) {
    const style = document.createElement('style');
    style.textContent = ':root{' +
      '--dsw-alias-bg-base:#1a1a1a;' +
      '--dsw-alias-bg-layer-1:#242424;' +
      '--dsw-alias-bg-layer-2:#2d2d2d;' +
      '--dsw-alias-bg-overlay:#242424;' +
      '--dsw-alias-border-l1:#303030;' +
      '--dsw-alias-border-l2:#3d3d3d;' +
      '--dsw-alias-brand-primary:#f2f3f5;' +
      '--dsw-alias-label-primary:#ececec;' +
      '--dsw-alias-label-secondary:#9aa1ab;' +
      '--dsw-alias-state-error-primary:#f2776b;' +
      '--dsw-alias-state-success-primary:#4ec97a;' +
      '--dsw-alias-state-warn-primary:#e0a83c;' +
      '--dsw-alias-state-idle-primary:#6c737d;' +
      '}';
    document.head.appendChild(style);
  }
</script>
</head><body><div id="root"></div>
<script>
  window.__keyrelayRegistry = [];
  window.__ModuleLoader__ = { load(def) { window.__keyrelayRegistry.push(def) } };
</script>
<script src="/react.js"></script>
<script src="/react-dom.js"></script>
<script src="/client.js"></script>
<script>
  (function () {
    const definition = window.__keyrelayRegistry[0];
    const requireShim = (name) => {
      if (name === 'react' || name === 'react/jsx-runtime') return React;
      throw new Error('unexpected import: ' + name);
    };
    const plugin = definition.factory(requireShim);
    const registered = [];
    const noop = () => () => {};
    const ctx = {
      get: (name) => (name === 'locale' ? { getLocale: () => ({ active: 'zh' }) } : undefined),
      effect: (fn) => { const d = fn(); return typeof d === 'function' ? d : noop(); },
      slots: { inject: (key, cb) => { const d = cb(); return typeof d === 'function' ? d : noop(); }, register: (options, component) => { registered.push({ options, component }); return noop(); } },
    };
    plugin.apply(ctx);
    const main = registered.find((entry) => entry.options.name === 'main');
    ReactDOM.createRoot(document.getElementById('root')).render(React.createElement(main.component));
    window.__keyrelayReady = true;
  })();
</script>
</body></html>`

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('end', () => resolve(Buffer.concat(chunks)))
    req.on('error', reject)
  })
}

async function sendFile(res, file, type) {
  try {
    const text = await readFile(file)
    res.writeHead(200, { 'content-type': type, 'cache-control': 'no-store' })
    res.end(text)
  } catch {
    res.writeHead(404)
    res.end('missing')
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(`${origin}${req.url}`)
  const pathname = url.pathname
  if (req.method === 'GET' && pathname === '/harness.html') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' })
    res.end(HTML)
    return
  }
  if (req.method === 'GET' && pathname === '/client.js') return sendFile(res, path.join(root, 'client.js'), 'text/javascript; charset=utf-8')
  if (req.method === 'GET' && pathname === '/react.js') return sendFile(res, path.join(VENDOR, 'react/umd/react.development.js'), 'text/javascript; charset=utf-8')
  if (req.method === 'GET' && pathname === '/react-dom.js') return sendFile(res, path.join(VENDOR, 'react-dom/umd/react-dom.development.js'), 'text/javascript; charset=utf-8')
  if (req.method === 'GET' && pathname === '/favicon.ico') {
    res.writeHead(204)
    res.end()
    return
  }
  if (pathname.startsWith('/p/')) {
    // A stand-in platform: echoes what arrived, which is the failure mode a
    // real service shows when it repeats your credential back.
    const platform = pathname.split('/')[2]
    await readBody(req)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(
      JSON.stringify({
        platform,
        probe: true,
        receivedAuth: req.headers.authorization ?? null,
        receivedApiKey: req.headers['x-api-key'] ?? null,
        virtualKey: url.searchParams.get('key') ? 'present (URL parameter)' : null,
      }),
    )
    return
  }
  const opPath =
    process.env.HARNESS_NO_OP === '1'
      ? false
      : process.env.HARNESS_ONLY_LEGACY === '1'
        ? pathname === '/api/keyrelay/op'
        : pathname === '/api/keytoagent/op' || pathname === '/api/keyrelay/op'
  if (opPath && req.method === 'POST') {
    try {
      const body = await readBody(req)
      const request = new Request(`${origin}${req.url}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body })
      const response = await R.handleOp(ctx, request)
      const text = await response.text()
      res.writeHead(response.status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
      res.end(text)
    } catch (error) {
      res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify({ ok: false, error: { code: 'HARNESS', message: String(error?.message || error) } }))
    }
    return
  }
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' })
  res.end('not found')
})

server.listen(PORT, '127.0.0.1', () => {
  console.log(`harness ready: ${origin}/harness.html`)
})
