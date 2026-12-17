/**
 * Headless contract test for the Key Relay Host half.
 *
 * Drives the real plugin module against a fake Cordis context (fake credential
 * store, fake approval service) and a local HTTP server standing in for a
 * third-party API. It proves the parts a live install cannot prove without a
 * real key: that the key is injected on the wire, never returned, that policy
 * denies escapes, and that writes need approval.
 *
 * Run: node tests/contract.test.mjs
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import { __testing as R } from '../index.js'

// A fixed wrapping key keeps tests away from the machine keychain and ~/.dsh.
process.env.KEYTOAGENT_MASTER_KEY = Buffer.from('a'.repeat(32), 'utf8').toString('base64')

const SECRET = 'kr-test-secret-abc123456789'

/** Mirror the real provider's durable rule: a record must be JSON-representable. */
function assertJsonable(value, path = 'payload') {
  if (value === null) return
  if (Array.isArray(value)) {
    value.forEach((entry, index) => assertJsonable(entry, `${path}[${index}]`))
    return
  }
  if (typeof value === 'object') {
    for (const [key, entry] of Object.entries(value)) assertJsonable(entry, `${path}.${key}`)
    return
  }
  if (typeof value === 'string' || typeof value === 'boolean') return
  if (typeof value === 'number' && Number.isFinite(value)) return
  throw new TypeError(`record ${path} holds a value JSON cannot represent`)
}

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
    if (next !== undefined) {
      assertJsonable(next, `record "${key}"`)
      this.records.set(String(key), JSON.parse(JSON.stringify(next)))
    }
    return next
  }
  async deleteRecord(key) {
    this.records.delete(String(key))
  }
}

function harness({ approvalOutcome = 'rejected', withApproval = true } = {}) {
  const credentials = new FakeCredentials()
  const approvals = []
  const ctx = {
    get(name) {
      if (name === 'credentials') return credentials
      if (name === 'approval' && withApproval) {
        return {
          async request(request) {
            approvals.push(request)
            return approvalOutcome
          },
        }
      }
      return undefined
    },
    effect(fn) {
      const dispose = fn()
      return typeof dispose === 'function' ? dispose : () => {}
    },
    tools: {
      tool: undefined,
      register(definition) {
        this.tool = definition
        return () => {
          this.tool = undefined
        }
      },
    },
  }
  R.defineTool(ctx)
  return { ctx, credentials, tool: ctx.tools.tool, approvals }
}

/* A stand-in API: records what arrived, echoes the auth header back (the
 * realistic "the service echoes your credential in an error" failure mode),
 * and exposes a write endpoint. */
function startServer() {
  const seen = []
  const server = http.createServer((request, response) => {
    let body = ''
    request.on('data', (chunk) => {
      body += chunk
    })
    request.on('end', () => {
      seen.push({ method: request.method, url: request.url, headers: request.headers, body })
      response.setHeader('content-type', 'application/json')
      if (request.url.startsWith('/write')) {
        response.end(JSON.stringify({ ok: true, wrote: body.slice(0, 40) }))
        return
      }
      response.end(JSON.stringify({ path: request.url, echoedAuth: request.headers.authorization ?? null, echoedCustom: request.headers['x-api-key'] ?? null }))
    })
  })
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, base: `http://127.0.0.1:${server.address().port}`, seen })
    })
  })
}

const checks = []
function check(name, fn) {
  checks.push({ name, fn })
}

async function main() {
  const { server, base, seen } = await startServer()
  const channelInput = {
    id: 'demo',
    label: 'Demo API',
    baseUrl: base,
    methods: ['GET', 'HEAD', 'POST'],
    paths: ['/ok', '/write'],
    authHeader: 'Authorization',
    authPrefix: 'Bearer ',
  }

  check('an unknown channel is refused with a usable message', async () => {
    const { tool } = harness()
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'nope', path: '/ok' }), /no channel "nope"/)
  })

  check('a channel without a key fails loudly and points at the page', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'demo', path: '/ok' }), /has no key yet/)
  })

  check('the key is injected on the wire and never returned to the model', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const result = await tool.execute({ action: 'call', channel: 'demo', path: '/ok?x=1' })
    assert.equal(result.status, 200)
    const request = seen.at(-1)
    assert.equal(request.headers.authorization, `Bearer ${SECRET}`, 'the Host must inject the auth header')
    assert.equal(request.url, '/ok?x=1')
    // The fake API echoes the header back; the returned body must not carry it.
    assert.ok(!result.body.includes(SECRET), 'the secret must not appear in the tool result')
    assert.match(result.body, /redacted/)
    assert.ok(result.redactions >= 1, 'the echo must be counted as a redaction')
  })

  check('the tool result shape carries no secret anywhere', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const result = await tool.execute({ action: 'call', channel: 'demo', path: '/ok' })
    assert.ok(!JSON.stringify(result).includes(SECRET))
  })

  check('the model can discover channels but never a key', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const { channels } = await tool.execute({ action: 'channels' })
    assert.equal(channels.length, 1)
    assert.equal(channels[0].id, 'demo')
    assert.equal(channels[0].keySet, true)
    assert.ok(!JSON.stringify(channels).includes(SECRET))
  })

  check('the page state carries no secret', async () => {
    const { ctx } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const state = await R.stateOf(ctx)
    assert.ok(!JSON.stringify(state).includes(SECRET))
  })

  check('a path outside the allowed prefixes is refused before any request', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const before = seen.length
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'demo', path: '/ok/../private' }), /outside this channel/)
    assert.equal(seen.length, before, 'nothing may reach the network')
  })

  check('a prefix does not leak into a sibling path', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, { ...channelInput, paths: ['/ok'] })
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'demo', path: '/okay' }), /outside this channel/)
  })

  check('an absolute URL cannot be smuggled into the path', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'demo', path: 'https://evil.example/ok' }), /must start with/)
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'demo', path: '//evil.example/ok' }), /may not start with/)
  })

  check('a call cannot supply the channel authentication header', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    await assert.rejects(
      () => tool.execute({ action: 'call', channel: 'demo', path: '/ok', headers: { authorization: 'Bearer attacker' } }),
      /owned by the channel/,
    )
    await assert.rejects(
      () => tool.execute({ action: 'call', channel: 'demo', path: '/ok', headers: { cookie: 'a=b' } }),
      /may not be supplied/,
    )
  })

  check('a method outside the channel policy is refused', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, { ...channelInput, methods: ['GET'] })
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'demo', method: 'POST', path: '/write' }), /allows only GET/)
  })

  check('a write without an approval grant is stopped', async () => {
    const { ctx, tool, approvals } = harness({ approvalOutcome: 'rejected' })
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const before = seen.length
    await assert.rejects(
      () => tool.execute({ action: 'call', channel: 'demo', method: 'POST', path: '/write', body: '{"a":1}' }, { agent: {} }),
      /not approved/,
    )
    assert.equal(seen.length, before, 'the request must not be sent')
    assert.equal(approvals.length, 1, 'the human must be asked exactly once')
  })

  check('an allowed-once decision lets exactly that write through', async () => {
    const { ctx, tool } = harness({ approvalOutcome: 'allowed-once' })
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const result = await tool.execute({ action: 'call', channel: 'demo', method: 'POST', path: '/write', body: '{"a":1}' }, { agent: {} })
    assert.equal(result.status, 200)
    const request = seen.at(-1)
    assert.equal(request.method, 'POST')
    assert.equal(request.body, '{"a":1}')
    assert.equal(request.headers['content-type'], 'application/json')
    assert.equal(request.headers.authorization, `Bearer ${SECRET}`)
  })

  check('a write in a deployment without the approval service fails closed', async () => {
    const { ctx, tool } = harness({ withApproval: false })
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    await assert.rejects(
      () => tool.execute({ action: 'call', channel: 'demo', method: 'POST', path: '/write', body: '{}' }, { agent: {} }),
      /has no approval service/,
    )
  })

  check('redirects are reported, never followed', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    const server2 = http.createServer((request, response) => {
      response.writeHead(302, { location: 'https://evil.example/take' })
      response.end()
    })
    await new Promise((resolve) => server2.listen(0, '127.0.0.1', resolve))
    const redirectPort = `http://127.0.0.1:${server2.address().port}`
    await R.saveChannel(ctx, { ...channelInput, id: 'redir', baseUrl: redirectPort, paths: ['/'] })
    await R.saveKey(ctx, { channel: 'redir', key: SECRET })
    const result = await tool.execute({ action: 'call', channel: 'redir', path: '/start' })
    assert.equal(result.status, 302)
    assert.match(result.hint, /redirects are never followed/)
    assert.equal(seen.filter((entry) => entry.url.includes('evil')).length, 0)
    await new Promise((resolve) => server2.close(resolve))
  })

  check('the audit ring records calls without secrets', async () => {
    const { ctx, tool } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    await tool.execute({ action: 'call', channel: 'demo', path: '/ok' })
    const { calls } = await tool.execute({ action: 'audit' })
    assert.equal(calls.length, 1)
    assert.equal(calls[0].channel, 'demo')
    assert.equal(calls[0].status, 200)
    assert.ok(!JSON.stringify(calls).includes(SECRET))
  })

  check('deleting a channel removes both its policy and its key', async () => {
    const { ctx, credentials } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    assert.equal((await credentials.listRecords()).length, 2)
    await R.deleteChannel(ctx, { channel: 'demo' })
    assert.deepEqual(await credentials.listRecords(), [])
  })

  check('clearing a key leaves the channel policy in place but unusable', async () => {
    const { ctx, tool, credentials } = harness()
    await R.saveChannel(ctx, channelInput)
    await R.saveKey(ctx, { channel: 'demo', key: SECRET })
    await R.clearKey(ctx, { channel: 'demo' })
    assert.equal((await credentials.listRecords()).length, 1)
    await assert.rejects(() => tool.execute({ action: 'call', channel: 'demo', path: '/ok' }), /has no key yet/)
  })

  check('channel ids outside the record grammar are rejected', async () => {
    const { ctx } = harness()
    for (const id of ['Demo', 'demo spec', 'demo-spec', '1demo', 'a'.repeat(31)]) {
      await assert.rejects(() => R.saveChannel(ctx, { ...channelInput, id }), /channel id/)
    }
  })

  check('the page route never echoes a submitted key', async () => {
    const { ctx } = harness()
    await R.saveChannel(ctx, { label: 'Demo', baseUrl: 'https://api.example.invalid', methods: ['GET'], paths: ['/'] })
    const request = new Request('http://host/api/keyrelay/op', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ op: 'setKey', channel: 'demo', key: SECRET }),
    })
    const response = await R.handleOp(ctx, request)
    const text = await response.text()
    assert.ok(!text.includes(SECRET), 'the route answer must not repeat the key')
    assert.match(text, /"ok":true/)
  })

  check('the page route rejects an unknown op and a bad body', async () => {
    const { ctx } = harness()
    const bad = await R.handleOp(
      ctx,
      new Request('http://host/api/keyrelay/op', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ op: 'dropDatabase' }),
      }),
    )
    assert.equal(bad.status, 400)
    const noJson = await R.handleOp(ctx, new Request('http://host/api/keyrelay/op', { method: 'POST', body: 'not json' }))
    assert.equal(noJson.status, 400)
  })

  check('a ready-made platform carries its own policy without the human typing one', async () => {
    const spec = R.presetSpec('github')
    assert.equal(spec.baseUrl, 'https://api.github.com')
    assert.equal(spec.origin, 'https://api.github.com')
    assert.deepEqual(spec.methods, ['GET', 'POST'])
    assert.ok(spec.paths.includes('/user'))
    assert.equal(spec.authHeader, 'Authorization')
    assert.equal(spec.authPrefix, 'Bearer ')
    assert.equal(spec.keyUrl, 'https://github.com/settings/tokens')
    assert.equal(spec.test.path, '/user')
    const figma = R.presetSpec('figma')
    assert.equal(figma.authHeader, 'X-Figma-Token')
    const gitee = R.presetSpec('gitee')
    assert.equal(gitee.baseUrl, 'https://gitee.com/api/v5')
    assert.equal(gitee.origin, 'https://gitee.com')
    assert.equal(gitee.authQuery, 'access_token')
    assert.equal(gitee.authHeader, '')
    assert.deepEqual(gitee.methods, ['GET', 'POST', 'PUT'])
    assert.equal(gitee.askWrites, true)
    assert.ok(R.buildRequestUrl(gitee, '/user'))
    const amap = R.presetSpec('amap')
    assert.equal(amap.authQuery, 'key')
    assert.equal(amap.authHeader, '')
    // Presets warn about the permission they actually need, and the channel inherits it.
    assert.match(R.presetSpec('github').note, /403/)
    const instance = harness()
    const state = await R.saveChannel(instance.ctx, { preset: 'github', label: '工作 GitHub' })
    assert.match(state.channels[0].note, /建仓库需要/)
    const custom = await R.saveChannel(instance.ctx, { preset: 'github', label: '只读 GitHub', note: '只能读，别建仓库' })
    assert.equal(custom.channels.find((channel) => channel.name === '只读 GitHub').note, '只能读，别建仓库')
    // Page-writing methods stay out of a read-oriented preset; Slack writes ask first.
    assert.equal(R.presetSpec('notion').methods.includes('PATCH'), false)
    assert.equal(R.presetSpec('slack').askWrites, true)
    assert.equal(R.presetSpec('stripe').askWrites, true)
    assert.equal(R.presetSpec('github').askWrites, true, 'github can create repositories, so it asks first')
    assert.equal(R.presetSpec('gitlab').askWrites, false)
  })

  check('every ready-made platform is internally consistent', async () => {
    const ids = new Set()
    for (const preset of R.PRESETS) {
      assert.match(preset.id, /^[a-z][a-z0-9-]*$/, `preset id ${preset.id} must be a usable channel id`)
      assert.equal(ids.has(preset.id), false, `duplicate preset id ${preset.id}`)
      ids.add(preset.id)
      assert.ok(preset.name, `preset ${preset.id} needs a display name`)
      if (preset.template === true) {
        assert.ok(preset.methods.length > 0 && preset.paths.length > 0, `template ${preset.id} needs a method and path policy`)
        continue
      }
      assert.match(preset.baseUrl, /^https:\/\//, `preset ${preset.id} must use https`)
      assert.match(preset.keyUrl, /^https:\/\//, `preset ${preset.id} must link to an https page`)
      assert.ok(preset.tagline.zh && preset.tagline.en, `preset ${preset.id} needs both taglines`)
      assert.ok(preset.example.zh && preset.example.en, `preset ${preset.id} needs both examples`)
      assert.ok(preset.keyHint, `preset ${preset.id} needs a key format hint`)
      assert.ok(preset.methods.length > 0)
      for (const path of preset.paths) assert.match(path, /^\//)
      const spec = R.presetSpec(preset.id)
      assert.equal(spec.origin, new URL(preset.baseUrl).origin)
      assert.ok(spec.test, `preset ${preset.id} needs a connection probe`)
      assert.ok(R.buildRequestUrl(spec, spec.test.path), `preset ${preset.id} probe must be reachable inside its own policy`)
    }
  })

  check('the agent can set a platform up so the human only pastes a key', async () => {
    const { ctx, tool } = harness()
    const result = await tool.execute({ action: 'setup', preset: 'github' })
    assert.equal(result.setup, true)
    assert.equal(result.channel, 'github')
    assert.equal(result.name, 'GitHub')
    assert.equal(result.keySet, false)
    assert.equal(result.keyUrl, 'https://github.com/settings/tokens')
    const { channels } = await tool.execute({ action: 'channels' })
    assert.equal(channels.length, 1)
    assert.equal(channels[0].keySet, false)
    assert.ok(!JSON.stringify(result).toLowerCase().includes('secret'))
  })

  check('an unknown platform is refused with the list of real ones', async () => {
    const { tool } = harness()
    await assert.rejects(() => tool.execute({ action: 'setup', preset: 'myspace' }), /not a ready-made platform/)
  })

  check('the page can test a stored key against the platform', async () => {
    const { ctx } = harness()
    const github = R.PRESETS.find((preset) => preset.id === 'github')
    github.baseUrl = base
    github.test = { method: 'GET', path: '/echo' }
    github.paths = ['/']
    await R.saveChannel(ctx, { preset: 'github' })
    await R.saveKey(ctx, { channel: 'github', key: SECRET })
    const probe = await R.testChannel(ctx, { channel: 'github' })
    assert.equal(probe.ok, true)
    assert.equal(probe.status, 200)
    assert.ok(!JSON.stringify(probe).includes(SECRET))
    assert.match(seen.at(-1).headers.authorization, /^Bearer /)
  })

  check('the page route runs the same test op', async () => {
    const { ctx } = harness()
    await R.saveChannel(ctx, { preset: 'github' })
    await R.saveKey(ctx, { channel: 'github', key: SECRET })
    const response = await R.handleOp(
      ctx,
      new Request('http://host/api/keyrelay/op', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ op: 'test', channel: 'github' }),
      }),
    )
    const data = await response.json()
    assert.equal(data.ok, true)
    assert.equal(data.value.ok, true)
  })

  check('a custom platform derives an id from its name', async () => {
    const { ctx } = harness()
    const state = await R.saveChannel(ctx, { label: 'My Company API', baseUrl: base, methods: ['GET'], paths: ['/ok'] })
    assert.equal(state.channels.length, 1)
    assert.equal(state.channels[0].id, 'my-company-api')
    assert.equal(state.channels[0].preset, '')
  })

  let failures = 0
  for (const { name, fn } of checks) {
    try {
      await fn()
      console.log(`  ok   ${name}`)
    } catch (error) {
      failures += 1
      console.log(`  FAIL ${name}\n       ${error?.message || error}`)
    }
  }
  server.closeAllConnections?.()
  await new Promise((resolve) => server.close(resolve))
  console.log(`\n${checks.length - failures}/${checks.length} checks passed`)
  process.exit(failures > 0 ? 1 : 0)
}

await main()
