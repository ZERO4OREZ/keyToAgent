/**
 * Key Relay — Host half.
 *
 * One idea: the model names a *channel*, the Host holds the key.
 *
 *   the model names a channel  ──▶  the Host resolves the key from the
 *                                  credential store, sends the request,
 *                                  and returns the answer with secrets
 *                                  redacted
 *
 * The key is never in the tool schema, never in the arguments, never in the
 * tool result, and never in the session log.
 *
 * Two faces share this implementation:
 *
 *  1. the "Platform keys" page in the browser — one POST op route that lists
 *     ready-made platforms, creates a channel, stores or clears its key, and
 *     runs a one-click connection test;
 *  2. the agent — one `keyrelay` tool. `setup` builds a channel from a known
 *     platform without needing any secret, so the human only has to paste a
 *     key once in the page.
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const name = 'keyrelay'
export const inject = ['tools']

const OWNER = 'keyrelay'
const CHANNEL_ID = /^[a-z][a-z0-9-]{0,29}$/
const RESERVED_SUFFIX = /-(?:spec|cred)$/
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']
const BODY_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const FORBIDDEN_REQUEST_HEADERS = new Set([
  'authorization',
  'cookie',
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'expect',
  'upgrade',
  'te',
  'trailer',
  'proxy-authorization',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-prefix',
  'x-real-ip',
  'forwarded',
  'x-http-method-override',
  'x-http-method',
  'x-method-override',
  'x-original-url',
  'x-rewrite-url',
  'x-host',
])
const REQUEST_BODY_CAP = 64 * 1024
const KEY_CAP = 16 * 1024
const RESPONSE_CAP_DEFAULT = 6000
const RESPONSE_CAP_MAX = 40000
const TIMEOUT_DEFAULT = 15000
const AUDIT_SIZE = 60
const USER_AGENT = 'dsh-keyrelay/1.1'
const PAGE_LABEL_ZH = 'KeyToAgent'

/** Human-facing name/description text: single line, no control characters, capped. */
function sanitizeText(value, limit) {
  if (typeof value !== 'string') return ''
  return value
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/[`"<>\\]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, limit)
}
const PAGE_LABEL_EN = 'KeyToAgent'

/** Patterns for credentials a channel key is not — caught when a response echoes them. */
const TOKEN_PATTERNS = [
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{10,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{10,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{10,}/g,
  /\bglpat-[A-Za-z0-9_-]{10,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\bAIza[0-9A-Za-z_-]{10,}/g,
  /\bzsk-[A-Za-z0-9_-]{10,}/g,
  /\bfigd_[A-Za-z0-9_-]{10,}/g,
  /\blin_api_[A-Za-z0-9_-]{10,}/g,
]

/* ------------------------------------------------------------------------- *
 * Ready-made platforms
 *
 * A newcomer should never have to type a base URL or a path prefix: pick the
 * platform, and everything except the key is already known.
 * ------------------------------------------------------------------------- */

const PRESETS = [
  {
    id: 'openai-compatible',
    template: true,
    name: '大模型接口（OpenAI 兼容）',
    tagline: { zh: '填地址、钥匙、模型就能用', en: 'Base URL, key and model — that is it' },
    ability: 'call an OpenAI-compatible chat completion endpoint',
    keyHow: {
      zh: '在服务商后台创建 API key；服务需要提供 OpenAI 兼容的 /v1/chat/completions。',
      en: 'Create an API key in the provider dashboard; the service must expose an OpenAI-compatible /v1/chat/completions.',
    },
    keyHint: 'sk-…',
    keyUrl: '',
    methods: ['GET', 'POST'],
    paths: ['/v1'],
    auth: { mode: 'bearer' },
    note: '每次调用通常会计费；插件不设预算，请在服务商侧限额。',
    asksWrites: false,
    example: { zh: '用这个模型把这段话改得更正式', en: 'Use this model to make that paragraph more formal' },
  },
  {
    id: 'github',
    name: 'GitHub',
    tagline: { zh: '看仓库和 Issue；建仓库要看 token 权限', en: 'Read repos and issues; creating one depends on your token' },
    note: '建仓库需要这把 token 有 repo 写权限（classic）或 Administration 写权限（fine-grained）；只有只读权限时 GitHub 会返回 403。',
    ability: 'list repositories, read issues, read repository files and search',
    keyUrl: 'https://github.com/settings/tokens',
    keyHint: 'ghp_… 或 github_pat_…',
    keyHow: { zh: "GitHub → Settings → Developer settings → Personal access tokens；只读只勾 repo 的 read，要建仓库才勾 repo 的 write，不要给 delete。", en: "GitHub → Settings → Developer settings → Personal access tokens; grant repo read for reading, repo write only if you want repositories created, never delete." },
    baseUrl: 'https://api.github.com',
    methods: ['GET', 'POST'],
    paths: ['/user', '/users', '/repos', '/orgs', '/search', '/repositories'],
    headers: { accept: 'application/vnd.github+json' },
    auth: { mode: 'bearer' },
    test: { method: 'GET', path: '/user' },
    example: { zh: '帮我看看我 GitHub 上有哪些仓库', en: 'List my GitHub repositories' },
  },
  {
    id: 'gitlab',
    name: 'GitLab',
    tagline: { zh: '看项目、合并请求和 Issue', en: 'Read projects, merge requests and issues' },
    ability: 'list projects, read merge requests and issues',
    keyUrl: 'https://gitlab.com/-/user_settings/personal_access_tokens',
    keyHint: 'glpat-…',
    keyHow: { zh: "GitLab → Preferences → Access tokens；勾选 read_api 即可。", en: "GitLab → Preferences → Access tokens; read_api is enough." },
    baseUrl: 'https://gitlab.com/api/v4',
    methods: ['GET'],
    paths: ['/'],
    auth: { mode: 'bearer' },
    test: { method: 'GET', path: '/user' },
    example: { zh: '帮我列出 GitLab 上的项目', en: 'List my GitLab projects' },
  },
  {
    id: 'gitee',
    name: 'Gitee（码云）',
    tagline: { zh: '看仓库、Issue，也能建仓库（会先问你）', en: 'Read repos and issues, and create one (asks first)' },
    ability: 'list repositories, read issues, create repositories',
    keyUrl: 'https://gitee.com/profile/personal_access_tokens',
    keyHint: '32 位字母数字串（私人令牌）',
    keyHow: {
      zh: 'Gitee → 设置 → 私人令牌，勾选 projects（要读/写仓库必须勾；建仓库也需要它）。令牌会作为 access_token 参数自动带上。',
      en: 'Gitee → Settings → Personal access tokens; tick projects (required to read or write repositories, including creating one). The token is sent as the access_token query parameter.',
    },
    note: 'Gitee 用 access_token 查询参数鉴权；建仓库需要令牌勾选 projects，否则会返回 403。',
    baseUrl: 'https://gitee.com/api/v5',
    methods: ['GET', 'POST', 'PUT'],
    paths: ['/'],
    auth: { mode: 'query', name: 'access_token' },
    test: { method: 'GET', path: '/user' },
    example: { zh: '帮我看看我 Gitee 上有哪些仓库', en: 'List my Gitee repositories' },
  },
  {
    id: 'notion',
    name: 'Notion',
    tagline: { zh: '读你的知识库页面', en: 'Read your workspace pages' },
    ability: 'search pages and databases, read page content',
    keyUrl: 'https://www.notion.so/my-integrations',
    keyHint: 'secret_… 或 ntn_…',
    keyHow: { zh: "notion.so/my-integrations 新建集成，再把页面分享给它；只给读权限的集成最安全。", en: "Create an integration at notion.so/my-integrations, then share the pages with it; a read-only integration is safest." },
    baseUrl: 'https://api.notion.com',
    methods: ['GET', 'POST'], // PATCH would let a model rewrite pages; use a custom channel for that

    paths: ['/v1'],
    headers: { 'notion-version': '2022-06-28' },
    auth: { mode: 'bearer' },
    test: { method: 'GET', path: '/v1/users/me' },
    note: '预置只给读与检索（GET/POST），不含改写页面的 PATCH；集成也必须在 Notion 里把页面分享给它。',
    example: { zh: '帮我搜一下 Notion 里关于「周报」的页面', en: 'Search my Notion for the weekly report page' },
  },
  {
    id: 'linear',
    name: 'Linear',
    tagline: { zh: '看 Issue 和项目进度', en: 'Read issues and project progress' },
    ability: 'read teams, issues, projects through the GraphQL API',
    keyUrl: 'https://linear.app/settings/api',
    keyHint: 'lin_api_…',
    keyHow: { zh: "Linear → Settings → API → Personal API keys；建议只用于查询。", en: "Linear → Settings → API → Personal API keys; intended for queries." },
    baseUrl: 'https://api.linear.app',
    methods: ['POST'],
    paths: ['/graphql'],
    auth: { mode: 'bearer' },
    test: { method: 'POST', path: '/graphql', body: '{"query":"query { viewer { name email } }"}' },
    note: 'GraphQL 的查询与变更共用一个端点，插件无法区分；不想让它改 Issue 就别用它做写操作。',
    example: { zh: '帮我看看 Linear 上这周还有哪些 Issue 没关', en: 'Show the Linear issues still open this week' },
  },
  {
    id: 'openai',
    name: 'OpenAI',
    tagline: { zh: '让模型帮你整理、改写、生成', en: 'Use a model to rewrite, summarize or generate' },
    ability: 'call chat completions and embeddings',
    keyUrl: 'https://platform.openai.com/api-keys',
    keyHint: 'sk-…',
    keyHow: { zh: "platform.openai.com/api-keys 新建 secret key；可以在后台设置每月用量上限。", en: "Create a secret key at platform.openai.com/api-keys; set a monthly usage limit there." },
    baseUrl: 'https://api.openai.com',
    methods: ['GET', 'POST'],
    paths: ['/v1'],
    auth: { mode: 'bearer' },
    test: { method: 'GET', path: '/v1/models' },
    note: '每次调用都会花钱；插件不设预算，请在平台侧限制用量。',
    example: { zh: '用 OpenAI 把这段话改得更简洁', en: 'Use OpenAI to tighten this paragraph' },
  },
  {
    id: 'deepseek',
    name: 'DeepSeek',
    tagline: { zh: '用 DeepSeek 模型处理文字', en: 'Process text with the DeepSeek model' },
    ability: 'call chat completions and list models',
    keyUrl: 'https://platform.deepseek.com/api_keys',
    keyHint: 'sk-…',
    keyHow: { zh: "platform.deepseek.com/api_keys 新建 key；注意每次调用会花钱。", en: "Create a key at platform.deepseek.com/api_keys; each call costs money." },
    baseUrl: 'https://api.deepseek.com',
    methods: ['GET', 'POST'],
    paths: ['/chat', '/models', '/v1'],
    auth: { mode: 'bearer' },
    test: { method: 'GET', path: '/models' },
    note: '每次调用都会花钱；插件不设预算，请在平台侧限制用量。',
    example: { zh: '用 DeepSeek 帮我把这封邮件写成正式一点', en: 'Use DeepSeek to make this email more formal' },
  },
  {
    id: 'slack',
    name: 'Slack',
    tagline: { zh: '读频道消息、发通知', en: 'Read channel messages and post notices' },
    ability: 'read channels and messages, post messages',
    keyUrl: 'https://api.slack.com/apps',
    keyHint: 'xoxb-…',
    keyHow: { zh: "api.slack.com/apps 建一个 App、装到你的 workspace，取 Bot token；它可以用你的身份发消息。", en: "Create an app at api.slack.com/apps, install it to your workspace, and copy the bot token; it can post as you." },
    baseUrl: 'https://slack.com/api',
    methods: ['GET', 'POST'],
    paths: ['/'],
    auth: { mode: 'bearer' },
    asksWrites: true, // POST can speak as the human
    test: { method: 'GET', path: '/auth.test' },
    note: 'POST 会以你的身份发消息，每次都会先问你。',
    example: { zh: '帮我看看 Slack 里 #general 最近聊了什么', en: 'Summarize the latest messages in #general on Slack' },
  },
  {
    id: 'stripe',
    name: 'Stripe',
    tagline: { zh: '查余额、订单和客户', en: 'Read balance, charges and customers' },
    ability: 'read balance, charges, customers; write requests ask the human first',
    keyUrl: 'https://dashboard.stripe.com/apikeys',
    keyHint: 'sk_live_… 或 rk_…',
    keyHow: { zh: "dashboard.stripe.com/apikeys 取 secret key 或受限 key（rk_）；插件里的写操作会逐次问你。", en: "Take a secret or restricted key (rk_) from dashboard.stripe.com/apikeys; write calls ask you first." },
    baseUrl: 'https://api.stripe.com',
    methods: ['GET', 'POST'],
    paths: ['/v1'],
    auth: { mode: 'bearer' },
    test: { method: 'GET', path: '/v1/balance' },
    note: '写操作会真实创建/修改对象，每次都会先问你。',
    asksWrites: true,
    example: { zh: '帮我看看 Stripe 这个月收了多少钱', en: 'How much did Stripe collect this month' },
  },
  {
    id: 'vercel',
    name: 'Vercel',
    tagline: { zh: '查看项目和部署状态', en: 'Read projects and deployments' },
    ability: 'read projects, deployments and domains',
    keyUrl: 'https://vercel.com/account/tokens',
    keyHint: '一串无前缀的 token',
    keyHow: { zh: "vercel.com/account/tokens 新建 token；只读用途就够。", en: "Create a token at vercel.com/account/tokens; read-only use is enough." },
    baseUrl: 'https://api.vercel.com',
    methods: ['GET'],
    paths: ['/v2', '/v6', '/v9'],
    auth: { mode: 'bearer' },
    test: { method: 'GET', path: '/v2/user' },
    example: { zh: '帮我看看我 Vercel 上最近一次部署成功了吗', en: 'Did my latest Vercel deployment succeed' },
  },
  {
    id: 'figma',
    name: 'Figma',
    tagline: { zh: '读设计文件和评论', en: 'Read design files and comments' },
    ability: 'read file structure, components and comments',
    keyUrl: 'https://www.figma.com/developers/api#access-tokens',
    keyHint: 'figd_…',
    keyHow: { zh: "Figma → Settings → Security → Personal access tokens；只读用途。", en: "Figma → Settings → Security → Personal access tokens; read use only." },
    baseUrl: 'https://api.figma.com',
    methods: ['GET'],
    paths: ['/v1'],
    auth: { mode: 'header', name: 'X-Figma-Token' },
    test: { method: 'GET', path: '/v1/me' },
    example: { zh: '帮我看看这个 Figma 文件里有几个页面', en: 'How many pages does this Figma file have' },
  },
  {
    id: 'amap',
    name: '高德地图',
    tagline: { zh: '查地点、路线和天气', en: 'Look up places, routes and weather' },
    ability: 'geocode addresses, plan routes, read weather',
    keyUrl: 'https://console.amap.com/dev/key/app',
    keyHint: '一串字母数字',
    keyHow: { zh: "console.amap.com 创建应用后拿到 Web 服务 key；这是一串字母数字，不是付费密钥。", en: "Create an app at console.amap.com to get a Web service key; it is a plain alphanumeric string." },
    baseUrl: 'https://restapi.amap.com',
    methods: ['GET'],
    paths: ['/v3', '/v5'],
    auth: { mode: 'query', name: 'key' },
    test: { method: 'GET', path: '/v3/weather/weatherInfo?city=110000' },
    example: { zh: '帮我查一下北京今天天气', en: 'What is the weather in Beijing today' },
  },
]

const PRESET_BY_ID = new Map(PRESETS.map((preset) => [preset.id, preset]))
/** Preset ids a tool call may scaffold; the template ones need a base URL from the page. */
const SETUP_PRESET_IDS = PRESETS.filter((preset) => preset.template !== true).map((preset) => preset.id)

function authFields(auth) {
  if (auth.mode === 'header') return { authHeader: auth.name, authPrefix: '', authQuery: '' }
  if (auth.mode === 'query') return { authHeader: '', authPrefix: '', authQuery: auth.name }
  if (auth.mode === 'none') return { authHeader: '', authPrefix: '', authQuery: '' }
  return { authHeader: 'Authorization', authPrefix: 'Bearer ', authQuery: '' }
}

function presetSpec(id) {
  const preset = PRESET_BY_ID.get(id)
  if (preset === undefined) {
    throw new RelayError('NO_PRESET', `"${String(id)}" is not a ready-made platform; available: ${SETUP_PRESET_IDS.join(', ')} (the OpenAI-compatible template is created from the KeyToAgent page, it needs a base URL)`)
  }
  if (preset.template === true) {
    throw new RelayError('TEMPLATE_CHANNEL', 'this platform needs a base URL from the page; it cannot be set up by a tool call')
  }
  const url = new URL(preset.baseUrl)
  return normalizeStoredSpec(preset.id, {
    label: preset.name,
    tagline: preset.tagline,
    ability: preset.ability,
    keyUrl: preset.keyUrl,
    keyHint: preset.keyHint,
    keyHow: preset.keyHow,
    note: preset.note ?? '',
    example: preset.example,
    preset: preset.id,
    baseUrl: `${url.origin}${url.pathname.replace(/\/+$/, '')}`,
    origin: url.origin,
    methods: preset.methods,
    paths: preset.paths,
    defaultHeaders: preset.headers ?? {},
    test: preset.test,
    askWrites: preset.asksWrites !== undefined ? preset.asksWrites : preset.methods.some((method) => BODY_METHODS.has(method)),
    ...authFields(preset.auth),
  })
}

const summaryCache = new WeakMap()

/** Catalog display name only: user-created labels never reach the prompt. */
function catalogName(id) {
  const preset = PRESET_BY_ID.get(id)
  return preset === undefined ? 'custom platform' : preset.name
}

function channelSummaryLines(channels) {
  if (channels.length === 0) return ['- Configured now: nothing yet.']
  const shown = channels.slice(0, 12).map((channel) => {
    const flags = []
    if (channel.askWrites && channel.methods.some((method) => BODY_METHODS.has(method))) flags.push('write requests ask first')
    const methods = channel.methods.join('/')
    const paths = channel.paths.length > 4 ? `${channel.paths.slice(0, 4).join(', ')}, …` : channel.paths.join(', ')
    const spoken = `"${channel.name}"`
    const purpose = channel.purpose ? ` — ${channel.purpose}` : ''
    const note = channel.note ? ` · note: ${channel.note}` : ''
    const platform = catalogName(channel.preset)
    return `- #${channel.slot} · id ${channel.id}: ${spoken}${purpose}${note} (${platform}) · ${channel.keySet ? 'ready' : 'needs a key'} · ${methods} on ${channel.origin}${flags.length ? ` · ${flags.join(', ')}` : ''}`
  })
  if (channels.length > 12) shown.push(`- …and ${channels.length - 12} more`)
  return shown
}

function promptText(ctx) {
  const lines = [
    'Key Relay (platform keys): the human may have stored third-party API keys on this machine.',
    '- Those keys never enter this conversation. The `keyrelay` tool makes the Host send the request and inject the credential itself; every result is redacted. Never ask the human for an API key and never paste one into the conversation.',
    '- Ready-made platforms: github, gitlab, gitee, notion, linear, openai, deepseek, slack, stripe, vercel, figma, amap. If a task needs a platform that has no channel yet, call `keytoagent` with action "setup" and that id; the human then pastes the key once in the Platform keys page (平台钥匙).',
    ...channelSummaryLines(summaryCache.get(ctx) ?? []),
    '- One platform can hold several channels (their keys differ, the origin does not). Match the human\'s words to the number, quoted name or id; if two channels fit and the human did not name one, ask which channel — never guess, and never ask for a key.',
    '- With a channel configured, call action "channels" first to read its exact origin, methods and path prefixes before choosing a request.',
  ]
  return lines.join('\n')
}

const SKILL_NAME = 'key-channel'
const SKILL_DESCRIPTION =
  'KeyToAgent channels: the API keys the human stored locally, addressed as channels. Load this before any request that would use a platform key (GitHub, GitLab, Gitee, Notion, Linear, OpenAI, DeepSeek, Slack, Stripe, Vercel, Figma, Amap) — it lists each channel number, id, name, what the human says it is for, and its origin, methods and path prefixes, plus how to call the keytoagent tool.'
const SKILL_WHEN_TO_USE =
  'The user asks for something on a platform (create a repo, read issues, search Notion, call a model, …), asks which platforms are configured, or a request needs an API key.'

const skillRevision = new WeakMap()

/** Bumping the revision lets the catalog cache notice a changed channel set. */
function invalidateSkill(ctx) {
  skillRevision.set(ctx, (skillRevision.get(ctx) ?? 0) + 1)
  const control = skillControl.get(ctx)
  try {
    control?.invalidate?.()
  } catch {
    // invalidation is best effort
  }
}

const skillControl = new WeakMap()

function skillBody(ctx, channels) {
  const lines = [
    '# Key channels (KeyToAgent)',
    '',
    'The human stores third-party API keys on this machine. Those keys never enter the conversation: the `keytoagent` tool makes the Host send the request and inject the credential itself, so you plan with channel ids, never with secrets.',
    '',
    '## Configured channels',
  ]
  if (channels.length === 0) {
    lines.push('', 'Nothing is configured yet. Offer one of the ready-made platforms and tell the human to add it in the KeyToAgent page.')
  } else {
    lines.push('')
    for (const channel of channels) {
      const purpose = channel.purpose === '' ? '' : ` — ${channel.purpose}`
      const writes = channel.askWrites && channel.methods.some((method) => BODY_METHODS.has(method)) ? ', write requests ask the human first' : ''
      const noteLine = channel.note === '' ? [] : [`  - the human noted: ${channel.note}`]
      lines.push(
        `- #${channel.slot} · id \`${channel.id}\` · "${channel.name}"${purpose} · ${catalogName(channel.preset)} · ${channel.keySet ? 'ready' : 'needs a key'}`,
        ...noteLine,
        `  - origin ${channel.origin}`,
        `  - methods ${channel.methods.join(', ')}${writes}`,
        `  - paths ${channel.paths.join(', ')}`,
        ...(channel.model === '' ? [] : [`  - default model ${channel.model}`]),
      )
    }
  }
  lines.push(
    '',
    '## How to call',
    '1. Use `keytoagent` with `action: "channels"` when you need the live list again (it reports key readiness too).',
    '2. `action: "call"` with `channel`, `method`, `path` (must stay inside the listed paths) and an optional JSON `body`. `channel` accepts the number above (a human saying "2 号" or "#2"), the id, or the exact quoted name.',
    '3. A channel with no key yet is not usable: ask the human to open the KeyToAgent page and paste it there.',
    '4. A platform with no channel can be scaffolded with `action: "setup"` and its preset id; the human then pastes the key in the page.',
    '',
    '## Rules',
    '- Never ask for an API key and never paste one into the conversation.',
    '- One platform may hold several channels. Match the human\'s words to the number, quoted name or id; if two channels fit and the human did not name one, ask which channel — never guess.',
    '- Write requests may require the human\'s approval; a refusal means the request was not sent. Do not retry around it.',
    '- A channel note records what the human knows this key may do. Respect it: never assume a permission the note and the platform do not grant, and when the platform answers 401/403, report the limitation instead of retrying.',
  )
  return lines.join('\n')
}

function registerSkill(ctx) {
  const skills = typeof ctx?.get === 'function' ? ctx.get('skills') : undefined
  if (typeof skills?.registerProvider === 'function') {
    const provider = {
      name: 'keyrelay',
      async list() {
        return [
          {
            name: SKILL_NAME,
            description: SKILL_DESCRIPTION,
            whenToUse: SKILL_WHEN_TO_USE,
            invocation: { modelInvocable: true, userInvocable: true },
            source: 'custom',
            provider: 'keyrelay',
            rank: 300,
            locator: { revision: skillRevision.get(ctx) ?? 0 },
          },
        ]
      },
      async get() {
        const channels = await stateOf(ctx).then((state) => state.channels)
        return {
          name: SKILL_NAME,
          description: SKILL_DESCRIPTION,
          whenToUse: SKILL_WHEN_TO_USE,
          invocation: { modelInvocable: true, userInvocable: true },
          source: 'custom',
          provider: 'keyrelay',
          resourceBase: { kind: 'opaque', description: 'the local credential store of this Harness profile' },
          content: skillBody(ctx, channels),
        }
      },
    }
    ctx.effect(
      () =>
        skills.registerProvider((control) => {
          skillControl.set(ctx, control)
          return provider
        }),
      'keyrelay: skill provider',
    )
    return
  }
  // Fallback for a deployment without the skills seam: keep the prompt pointer.
  registerPromptSection(ctx)
}

function registerPromptSection(ctx) {
  const systemPrompt = typeof ctx?.get === 'function' ? ctx.get('systemPrompt') : undefined
  if (typeof systemPrompt?.section !== 'function') return
  const order = typeof systemPrompt.getSectionOrder === 'function' ? systemPrompt.getSectionOrder('MCP_SERVERS') + 100 : 3200
  ctx.effect(() => systemPrompt.section({ name: 'keyrelay', order, text: () => promptText(ctx) }), 'keyrelay: prompt section')
}

/** What the page shows for one platform card. */
function presetView(preset) {
  const template = preset.template === true
  return {
    template,
    id: preset.id,
    name: preset.name,
    tagline: preset.tagline,
    ability: preset.ability,
    keyUrl: preset.keyUrl,
    keyHint: preset.keyHint,
    keyHow: preset.keyHow,
    note: preset.note ?? '',
    example: preset.example,
    pathHint: template ? '' : preset.paths.includes('/') ? 'whole site' : preset.paths.join(', '),
    writes: preset.methods.filter((method) => method !== 'GET' && method !== 'HEAD').length > 0,
  }
}

/* ------------------------------------------------------------------------- *
 * Small failures with stable codes so the page can speak plain language
 * ------------------------------------------------------------------------- */

class RelayError extends Error {
  constructor(code, message, details) {
    super(message)
    this.name = 'RelayError'
    this.code = code
    this.details = details
  }
}

/* ------------------------------------------------------------------------- *
 * Credential records
 * ------------------------------------------------------------------------- */

function credentialsOf(ctx) {
  const credentials = typeof ctx?.get === 'function' ? ctx.get('credentials') : undefined
  if (credentials === undefined) {
    throw new RelayError('NO_STORE', 'the credential store is not mounted in this profile, so no key can be kept or used')
  }
  return credentials
}

/* ------------------------------------------------------------------------- *
 * Secrets at rest
 *
 * A channel key never reaches the credential file in clear text: it is sealed
 * with AES-256-GCM first. The wrapping key lives in the macOS Keychain when
 * that works, otherwise in a 0600 file beside the harness home. Both are
 * documented honestly: a same-UID process can still reach the wrapping key,
 * so this protects the file, not the OS user boundary.
 * ------------------------------------------------------------------------- */

const SECRET_PREFIX = 'k1:'
const MASTER_SERVICE = 'keytoagent-master'
const SECURITY = '/usr/bin/security'

function harnessHome() {
  const home = process.env.DSH_HOME
  if (typeof home === 'string' && home.trim() !== '') return home
  return path.join(os.homedir(), '.dsh')
}

const masterKeyPath = () => path.join(harnessHome(), '.keytoagent-master')

function readMasterFile() {
  try {
    if (!existsSync(masterKeyPath())) return undefined
    const text = readFileSync(masterKeyPath(), 'utf8').trim()
    if (text === '') return undefined
    try {
      chmodSync(masterKeyPath(), 0o600)
    } catch {
      // best effort
    }
    const key = Buffer.from(text, 'base64')
    return key.length === 32 ? key : undefined
  } catch {
    return undefined
  }
}

function readKeychainKey() {
  if (process.platform !== 'darwin') return undefined
  try {
    const out = execFileSync(SECURITY, ['find-generic-password', '-s', MASTER_SERVICE, '-a', os.userInfo().username, '-w'], {
      timeout: 2500,
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .toString()
      .trim()
    const key = Buffer.from(out, 'base64')
    return key.length === 32 ? key : undefined
  } catch {
    return undefined
  }
}

function writeKeychainKey(key) {
  if (process.platform !== 'darwin') return false
  try {
    execFileSync(SECURITY, ['add-generic-password', '-U', '-a', os.userInfo().username, '-s', MASTER_SERVICE, '-w', key.toString('base64')], {
      timeout: 2500,
      stdio: ['ignore', 'ignore', 'ignore'],
    })
    return true
  } catch {
    return false
  }
}

let cachedKeys

function masterKeys() {
  if (cachedKeys !== undefined) return cachedKeys
  const keys = []
  const add = (key) => {
    if (key === undefined) return
    if (!keys.some((known) => known.equals(key))) keys.push(key)
  }
  if (typeof process.env.KEYTOAGENT_MASTER_KEY === 'string' && process.env.KEYTOAGENT_MASTER_KEY.trim() !== '') {
    add(Buffer.from(process.env.KEYTOAGENT_MASTER_KEY.trim(), 'base64'))
  }
  add(readKeychainKey())
  add(readMasterFile())
  if (keys.length === 0) {
    const fresh = randomBytes(32)
    if (!writeKeychainKey(fresh)) {
      try {
        mkdirSync(harnessHome(), { recursive: true })
        writeFileSync(masterKeyPath(), `${fresh.toString('base64')}\n`, { mode: 0o600 })
        chmodSync(masterKeyPath(), 0o600)
      } catch {
        // without a wrapping key no secret can be stored
      }
    }
    add(fresh)
  }
  cachedKeys = keys
  return keys
}

function sealSecret(plain) {
  const [key] = masterKeys()
  if (key === undefined) throw new RelayError('NO_STORE', 'no wrapping key is available to protect this secret')
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const body = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()])
  return SECRET_PREFIX + Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64')
}

function openSecret(value) {
  if (typeof value !== 'string' || !value.startsWith(SECRET_PREFIX)) return undefined
  const raw = Buffer.from(value.slice(SECRET_PREFIX.length), 'base64')
  if (raw.length < 29) throw new RelayError('BAD_KEY', 'the stored key is damaged')
  const iv = raw.subarray(0, 12)
  const tag = raw.subarray(12, 28)
  const body = raw.subarray(28)
  for (const key of masterKeys()) {
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, iv)
      decipher.setAuthTag(tag)
      return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8')
    } catch {
      // keep trying the other wrapping key (keychain vs fallback file)
    }
  }
  throw new RelayError('NO_KEY', 'the stored key cannot be decrypted; its wrapping key changed')
}

const secretKey = (id) => `${OWNER}/${id}-cred`
const specKey = (id) => `${OWNER}/${id}-spec`

function assertChannelId(value) {
  if (typeof value !== 'string' || !CHANNEL_ID.test(value)) {
    throw new RelayError(
      'BAD_CHANNEL_ID',
      `channel id "${String(value)}" must be a lowercase identifier of at most 30 characters: letters, digits and hyphens, starting with a letter`,
    )
  }
  if (RESERVED_SUFFIX.test(value)) {
    throw new RelayError('BAD_CHANNEL_ID', `channel id "${value}" may not end with "-spec" or "-cred" (reserved for its own records)`)
  }
  return value
}

async function readSpec(credentials, id) {
  const record = await credentials.readRecord(specKey(id))
  if (record === undefined) return undefined
  if (record.kind !== 'grant' || typeof record.payload !== 'object' || record.payload === null) {
    throw new RelayError('BAD_RECORD', `the stored policy for channel "${id}" is not a channel record`)
  }
  return normalizeStoredSpec(id, record.payload)
}

async function writeSpec(credentials, spec) {
  // The credential store refuses a payload that does not survive a JSON round
  // trip, so normalize at this boundary instead of trusting every caller.
  const payload = JSON.parse(JSON.stringify(spec))
  try {
    await credentials.modifyRecord(specKey(spec.id), async () => ({ kind: 'grant', payload }))
  } catch (error) {
    throw new RelayError('STORE_REJECTED', `the credential store refused this record: ${String(error?.message || error)}`)
  }
}

async function readSecret(credentials, id) {
  const record = await credentials.readRecord(secretKey(id))
  if (record === undefined || record.kind !== 'api-key') return undefined
  const value = record.key
  if (typeof value !== 'string' || value.length === 0) return undefined
  if (value.startsWith(SECRET_PREFIX)) return openSecret(value)
  // A pre-encryption record: use it once, then reseal it in place.
  try {
    await credentials.modifyRecord(secretKey(id), async () => ({ kind: 'api-key', key: sealSecret(value) }))
  } catch {
    // a failed reseal keeps the legacy value usable for this call
  }
  return value
}

async function secretState(credentials, id) {
  try {
    const record = await credentials.readRecord(secretKey(id))
    if (record === undefined || record.kind !== 'api-key') return 'missing'
    const value = record.key
    if (typeof value !== 'string' || value === '') return 'missing'
    if (!value.startsWith(SECRET_PREFIX)) return 'ready'
    return openSecret(value) === undefined ? 'missing' : 'ready'
  } catch (error) {
    // A sealed value that cannot be opened is a damaged/wrong-wrapping-key
    // state, not an absent key: the human must replace it.
    return 'unreadable'
  }
}

async function listChannelIds(credentials) {
  const records = await credentials.listRecords()
  const ids = []
  for (const record of records) {
    const key = typeof record === 'string' ? record : record?.key
    if (typeof key !== 'string') continue
    if (!key.startsWith(`${OWNER}/`)) continue
    if (!key.endsWith('-spec')) continue
    const id = key.slice(OWNER.length + 1, -'-spec'.length)
    if (CHANNEL_ID.test(id)) ids.push(id)
  }
  return ids.sort()
}

/* ------------------------------------------------------------------------- *
 * Channel policy
 * ------------------------------------------------------------------------- */

function clampNumber(value, min, fallback, max) {
  const parsed = typeof value === 'number' ? value : Number.parseFloat(value)
  if (!Number.isFinite(parsed)) return fallback
  return Math.min(max, Math.max(min, Math.round(parsed)))
}

function normalizeStoredSpec(id, raw) {
  return {
    id,
    label: sanitizeText(raw.label, 24) || id,
    purpose: sanitizeText(raw.purpose, 40),
    note: sanitizeText(raw.note, 200),
    model: sanitizeText(raw.model, 80),
    slot: typeof raw.slot === 'number' && Number.isInteger(raw.slot) && raw.slot > 0 && raw.slot <= 99 ? raw.slot : 0,
    tagline: typeof raw.tagline === 'object' && raw.tagline !== null ? raw.tagline : { zh: '', en: '' },
    ability: typeof raw.ability === 'string' ? raw.ability : 'call this platform',
    keyUrl: typeof raw.keyUrl === 'string' && /^https:\/\//.test(raw.keyUrl) ? raw.keyUrl : '',
    keyHint: typeof raw.keyHint === 'string' ? raw.keyHint : '',
    keyHow: typeof raw.keyHow === 'object' && raw.keyHow !== null ? raw.keyHow : { zh: '', en: '' },
    example: typeof raw.example === 'object' && raw.example !== null ? raw.example : { zh: '', en: '' },
    preset: typeof raw.preset === 'string' ? raw.preset : '',
    baseUrl: raw.baseUrl,
    origin: raw.origin,
    methods: Array.isArray(raw.methods) && raw.methods.length > 0 ? raw.methods : ['GET'],
    paths: Array.isArray(raw.paths) && raw.paths.length > 0 ? raw.paths : ['/'],
    defaultHeaders: typeof raw.defaultHeaders === 'object' && raw.defaultHeaders !== null ? raw.defaultHeaders : {},
    authHeader: typeof raw.authHeader === 'string' ? raw.authHeader : 'Authorization',
    authPrefix: typeof raw.authPrefix === 'string' ? raw.authPrefix : 'Bearer ',
    authQuery: typeof raw.authQuery === 'string' ? raw.authQuery : '',
    askWrites: raw.askWrites !== false,
    testable: typeof raw.test === 'object' && raw.test !== null && raw.test.path !== undefined,
    ...(typeof raw.test === 'object' && raw.test !== null && typeof raw.test.path === 'string'
      ? {
          test: {
            method: typeof raw.test.method === 'string' ? raw.test.method : 'GET',
            path: raw.test.path,
            ...(typeof raw.test.body === 'string' ? { body: raw.test.body } : {}),
          },
        }
      : {}),
    timeoutMs: clampNumber(raw.timeoutMs, 1000, TIMEOUT_DEFAULT, 60000),
    maxResponseChars: clampNumber(raw.maxResponseChars, 500, RESPONSE_CAP_DEFAULT, RESPONSE_CAP_MAX),
  }
}

function normalizeBaseUrl(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') throw new RelayError('BAD_BASE_URL', 'a base URL is required')
  let url
  try {
    url = new URL(raw.trim())
  } catch {
    throw new RelayError('BAD_BASE_URL', `"${raw}" is not an absolute URL`)
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new RelayError('BAD_BASE_URL', 'the base URL must use http or https')
  if (url.username !== '' || url.password !== '') throw new RelayError('BAD_BASE_URL', 'the base URL may not embed credentials')
  if (url.search !== '' || url.hash !== '') throw new RelayError('BAD_BASE_URL', 'the base URL may not carry a query string or fragment')
  const pathname = url.pathname.replace(/\/+$/, '')
  return { baseUrl: `${url.origin}${pathname}`, origin: url.origin }
}

function normalizePaths(raw) {
  if (raw === undefined || raw === null) return ['/']
  const list = Array.isArray(raw) ? raw : String(raw).split(',')
  const paths = []
  for (const entry of list) {
    if (typeof entry !== 'string') continue
    const path = entry.trim()
    if (path === '') continue
    if (!path.startsWith('/')) throw new RelayError('BAD_PATH', `allowed path "${path}" must start with "/"`)
    if (path.includes('?') || path.includes('#') || path.includes('\\')) throw new RelayError('BAD_PATH', `allowed path "${path}" may hold no query, fragment or backslash`)
    paths.push(path)
  }
  if (paths.length === 0) paths.push('/')
  return paths
}

function normalizeMethods(raw) {
  if (raw === undefined || raw === null) return ['GET']
  const list = Array.isArray(raw) ? raw : [raw]
  const methods = []
  for (const entry of list) {
    if (typeof entry !== 'string') continue
    const method = entry.trim().toUpperCase()
    if (method === '') continue
    if (!METHODS.includes(method)) throw new RelayError('BAD_METHOD', `method "${method}" is not one of ${METHODS.join(', ')}`)
    if (!methods.includes(method)) methods.push(method)
  }
  if (methods.length === 0) throw new RelayError('BAD_METHOD', 'a channel needs at least one allowed method')
  return methods
}

function slugify(value, fallback) {
  const slug = String(value ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 28)
  if (slug === '' || !CHANNEL_ID.test(slug) || RESERVED_SUFFIX.test(slug)) return fallback
  return slug
}

/** Build a channel from either a ready-made platform or the advanced form. */
function normalizeDefaultHeaders(raw, authHeader) {
  if (raw === undefined || raw === null) return {}
  let source = raw
  if (typeof raw === 'string') {
    source = {}
    for (const line of raw.split('\n')) {
      const text = line.trim()
      if (text === '') continue
      const at = text.indexOf(':')
      if (at <= 0) throw new RelayError('BAD_HEADERS', `header line "${text}" needs "Name: value"`)
      source[text.slice(0, at).trim()] = text.slice(at + 1).trim()
    }
  }
  if (typeof source !== 'object' || Array.isArray(source)) throw new RelayError('BAD_HEADERS', 'default headers must be an object or "Name: value" lines')
  const out = {}
  for (const [rawName, rawValue] of Object.entries(source)) {
    const name = String(rawName).trim().toLowerCase()
    if (name === '' || !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) throw new RelayError('BAD_HEADERS', `"${rawName}" is not a valid header name`)
    if (FORBIDDEN_REQUEST_HEADERS.has(name)) throw new RelayError('BAD_HEADERS', `the "${name}" header may not be a default header`)
    if (authHeader !== '' && name === authHeader.toLowerCase()) throw new RelayError('BAD_HEADERS', `the "${name}" header is the channel credential`)
    if (typeof rawValue !== 'string') throw new RelayError('BAD_HEADERS', `header "${name}" needs a string value`)
    if (rawValue.length > 4000 || /[\r\n\u0000]/.test(rawValue)) throw new RelayError('BAD_HEADERS', `header "${name}" has an unusable value`)
    out[name] = rawValue
  }
  return out
}

function validateChannel(input, credentials) {
  if (input === null || typeof input !== 'object') throw new RelayError('BAD_INPUT', 'expected a channel object')
  if (typeof input.preset === 'string' && input.preset !== '') {
    const preset = PRESET_BY_ID.get(input.preset)
    if (preset?.template === true) {
      const { baseUrl, origin } = normalizeBaseUrl(input.baseUrl)
      const name = sanitizeText(input.label, 24)
      const host = new URL(baseUrl).hostname
      const id = input.id !== undefined && input.id !== '' ? assertChannelId(input.id) : slugify(name || host, 'llm')
      const auth = authFields(preset.auth)
      const note = sanitizeText(input.note, 200)
      return normalizeStoredSpec(id, {
        label: name !== '' ? name : host,
        purpose: sanitizeText(input.purpose, 40),
        note: note !== '' ? note : (preset.note ?? ''),
        model: sanitizeText(input.model, 80),
        defaultHeaders: normalizeDefaultHeaders(input.defaultHeaders, auth.authHeader),
        preset: preset.id,
        tagline: preset.tagline,
        ability: preset.ability,
        keyUrl: preset.keyUrl,
        keyHint: preset.keyHint,
        keyHow: preset.keyHow,
        example: preset.example,
        baseUrl,
        origin,
        methods: preset.methods,
        paths: preset.paths,
        askWrites: preset.asksWrites !== true ? false : false,
        ...auth,
      })
    }
    const spec = presetSpec(input.preset)
    const name = sanitizeText(input.label, 24)
    if (name !== '') spec.label = name
    spec.purpose = sanitizeText(input.purpose, 40)
    spec.model = sanitizeText(input.model, 80)
    if (sanitizeText(input.note, 200) !== '') spec.note = sanitizeText(input.note, 200)
    return spec
  }
  const { baseUrl, origin } = normalizeBaseUrl(input.baseUrl)
  const methods = normalizeMethods(input.methods)
  const paths = normalizePaths(input.paths)
  const name = typeof input.label === 'string' && input.label.trim() !== '' ? input.label.trim().slice(0, 60) : ''
  const id = input.id !== undefined && input.id !== '' ? assertChannelId(input.id) : slugify(name || origin, 'custom')
  const authMode = typeof input.auth === 'string' ? input.auth : 'bearer'
  const authName = typeof input.authName === 'string' ? input.authName.trim() : ''
  let authHeader = 'Authorization'
  let authPrefix = 'Bearer '
  let authQuery = ''
  if (authMode === 'x-api-key') {
    authHeader = 'X-Api-Key'
    authPrefix = ''
  } else if (authMode === 'query') {
    authQuery = authName !== '' ? authName : 'key'
    authHeader = ''
    authPrefix = ''
  } else if (authMode === 'none') {
    authHeader = ''
    authPrefix = ''
  }
  if (authHeader !== '' && !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(authHeader)) throw new RelayError('BAD_HEADER', `"${authHeader}" is not a valid header name`)
  const testPath = typeof input.testPath === 'string' ? input.testPath.trim() : ''
  if (testPath !== '' && !testPath.startsWith('/')) throw new RelayError('BAD_PATH', 'the test path must start with "/"')
  if (testPath !== '' && !methods.includes('GET')) throw new RelayError('BAD_METHOD', 'testing a channel needs GET among the allowed methods')
  return normalizeStoredSpec(id, {
    label: name || id,
    purpose: sanitizeText(input.purpose, 40),
    note: sanitizeText(input.note, 200),
    model: sanitizeText(input.model, 80),
    defaultHeaders: normalizeDefaultHeaders(input.defaultHeaders, authHeader),
    ability: 'call the configured platform',
    test: testPath === '' ? undefined : { method: 'GET', path: testPath },
    baseUrl,
    origin,
    methods,
    paths,
    authHeader,
    authPrefix,
    authQuery,
    askWrites: input.askWrites !== false,
  })
}

/* ------------------------------------------------------------------------- *
 * Request building and redaction
 * ------------------------------------------------------------------------- */

function buildRequestUrl(spec, rawPath) {
  if (typeof rawPath !== 'string' || rawPath === '') throw new RelayError('BAD_PATH', 'path is required, for example "/user/repos?per_page=5"')
  if (!rawPath.startsWith('/')) throw new RelayError('BAD_PATH', 'path must start with "/"')
  if (rawPath.length > 2048) throw new RelayError('BAD_PATH', 'path is longer than 2048 characters')
  if (/[\s\u0000-\u001f\u007f]/.test(rawPath)) throw new RelayError('BAD_PATH', 'path may not contain whitespace or control characters')
  if (rawPath.includes('\\')) throw new RelayError('BAD_PATH', 'path may not contain a backslash')
  if (rawPath.startsWith('//')) throw new RelayError('BAD_PATH', 'path may not start with "//"')
  assertPathSegments(rawPath.split('?')[0])
  let url
  try {
    url = new URL(spec.baseUrl + rawPath)
  } catch {
    throw new RelayError('BAD_PATH', `path "${rawPath}" does not form a URL with the channel base`)
  }
  if (url.origin !== spec.origin) throw new RelayError('BAD_PATH', 'path escapes the channel base URL')
  if (!pathAllowed(spec.paths, url.pathname)) {
    throw new RelayError('PATH_NOT_ALLOWED', `path "${url.pathname}" is outside this channel's allowed prefixes (${spec.paths.join(', ')})`)
  }
  return url
}

/**
 * Reject path tricks that an upstream server may resolve differently from the
 * URL parser: matrix-parameter semicolons, overlong UTF-8, null bytes, and
 * percent-encoded dot/slash/backslash — including double encoding.
 */
function assertPathSegments(pathPart) {
  if (pathPart.includes(';')) throw new RelayError('BAD_PATH', 'path may not contain ";"')
  if (/[％．／＼]/u.test(pathPart)) throw new RelayError('BAD_PATH', 'path may not contain fullwidth separators')
  if (/%(?:2e|2f|5c|252e|252f|255c|00|c0|ef%bc%8e|ef%bc%8f)/i.test(pathPart)) {
    throw new RelayError('BAD_PATH', 'path may not carry percent-encoded dot, slash, backslash or null characters')
  }
  let decoded
  try {
    decoded = decodeURIComponent(pathPart)
  } catch {
    throw new RelayError('BAD_PATH', 'path carries an invalid percent-encoding')
  }
  if (decoded === pathPart) return
  if (decoded.includes('\\') || decoded.includes('\u0000') || decoded.includes(';') || /(^|\/)\.\.(\/|$)/.test(decoded)) {
    throw new RelayError('BAD_PATH', 'path decodes to a traversal, null or matrix segment')
  }
  if (/%(?:2e|2f|5c|00)/i.test(decoded)) throw new RelayError('BAD_PATH', 'path decodes to another percent-encoding layer')
  if (/^\/\//.test(decoded)) throw new RelayError('BAD_PATH', 'path decodes to a scheme-relative target')
}

function pathAllowed(paths, pathname) {
  return paths.some((prefix) => {
    if (prefix === '/') return true
    if (pathname === prefix) return true
    return pathname.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`)
  })
}

function requestHeaders(spec, agentHeaders) {
  const headers = {}
  for (const [rawName, rawValue] of Object.entries(spec.defaultHeaders ?? {})) {
    if (typeof rawValue !== 'string') continue
    if (rawValue === '') continue
    headers[String(rawName).toLowerCase()] = rawValue
  }
  if (agentHeaders !== undefined && agentHeaders !== null) {
    if (typeof agentHeaders !== 'object' || Array.isArray(agentHeaders)) throw new RelayError('BAD_HEADERS', 'headers must be an object of header names to string values')
    for (const [rawName, rawValue] of Object.entries(agentHeaders)) {
      const name = String(rawName).trim().toLowerCase()
      if (name === '' || !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(name)) throw new RelayError('BAD_HEADERS', `"${rawName}" is not a valid header name`)
      if (name === spec.authHeader.toLowerCase()) throw new RelayError('BAD_HEADERS', `the "${spec.authHeader}" header is owned by the channel and cannot be supplied by a call`)
      if (FORBIDDEN_REQUEST_HEADERS.has(name)) throw new RelayError('BAD_HEADERS', `the "${name}" header may not be supplied by a call`)
      if (typeof rawValue !== 'string') throw new RelayError('BAD_HEADERS', `header "${name}" needs a string value`)
      if (rawValue.length > 4000 || /[\r\n\u0000]/.test(rawValue)) throw new RelayError('BAD_HEADERS', `header "${name}" has an unusable value`)
      headers[name] = rawValue
    }
  }
  headers['user-agent'] = USER_AGENT
  headers.accept ??= 'application/json'
  return headers
}

function redactForms(secret) {
  if (typeof secret !== 'string' || secret.length < 4) return []
  const forms = new Set([secret])
  try {
    forms.add(encodeURIComponent(secret))
    forms.add(encodeURI(secret))
  } catch {
    // lone surrogates cannot be encoded; the raw form stays covered
  }
  try {
    const latin = /^[\x00-\x7f]*$/.test(secret)
    if (latin) {
      const b64 = Buffer.from(secret, 'latin1').toString('base64')
      forms.add(b64)
      forms.add(b64.replace(/=+$/, ''))
      forms.add(b64.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'))
      forms.add(Buffer.from(secret, 'latin1').toString('hex'))
      forms.add(Buffer.from(secret, 'latin1').toString('hex').toUpperCase())
    }
  } catch {
    // ignore an exotic key
  }
  return [...forms].filter((form) => form.length >= 4)
}

function redact(text, secret) {
  let count = 0
  let output = text
  for (const form of redactForms(secret)) {
    if (!output.includes(form)) continue
    output = output.split(form).join('«redacted:channel-key»')
    count += 1
  }
  for (const pattern of TOKEN_PATTERNS) {
    output = output.replace(pattern, () => {
      count += 1
      return '«redacted:token»'
    })
  }
  return { text: output, count }
}

async function readCappedBody(response, cap) {
  const body = response.body
  if (body === null || typeof body?.getReader !== 'function') {
    const text = await response.text()
    const sliced = text.length > cap ? text.slice(0, cap) : text
    return { text: sliced, truncated: sliced.length < text.length, bytes: text.length }
  }
  const reader = body.getReader()
  const decoder = new TextDecoder()
  let text = ''
  let bytes = 0
  let truncated = false
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    bytes += value.byteLength
    text += decoder.decode(value, { stream: true })
    if (text.length >= cap) {
      truncated = true
      try {
        await reader.cancel()
      } catch {
        // already closed by the peer
      }
      break
    }
  }
  text += decoder.decode()
  if (text.length > cap) {
    text = text.slice(0, cap)
    truncated = true
  }
  return { text, truncated, bytes }
}

const RESPONSE_HEADER_ALLOWLIST = ['content-type', 'location', 'retry-after', 'x-ratelimit-remaining', 'x-ratelimit-reset', 'x-request-id']

function pickedResponseHeaders(headers, secret) {
  const picked = {}
  for (const name of RESPONSE_HEADER_ALLOWLIST) {
    const value = headers.get(name)
    if (value !== null) picked[name] = redact(value, secret).text.slice(0, 400)
  }
  return picked
}

/* ------------------------------------------------------------------------- *
 * One relayed call
 * ------------------------------------------------------------------------- */

async function requestApproval(ctx, spec, method, path, exec) {
  if (!spec.askWrites) return
  if (method === 'GET' || method === 'HEAD') return
  const approval = typeof ctx?.get === 'function' ? ctx.get('approval') : undefined
  if (approval === undefined || typeof approval.request !== 'function') {
    throw new RelayError('NO_APPROVAL', `${method} needs user approval, and this session has no approval service`)
  }
  if (exec?.agent === undefined) {
    throw new RelayError('NO_APPROVAL', 'a write request must run inside a model turn, or no one can be asked')
  }
  const outcome = await approval.request({
    agent: exec.agent,
    toolName: 'keytoagent',
    callId: exec.callId,
    reason: `Key Relay wants to send ${method} to channel "${spec.id}" at ${path}`,
    signal: exec.signal,
  })
  if (outcome !== 'allowed-once') throw new RelayError('NOT_APPROVED', `the ${method} request was not approved (${String(outcome)})`)
}

async function runRelay(ctx, credentials, input, exec, options = {}) {
  const id = await resolveChannelReference(credentials, input.channel)
  const spec = await readSpec(credentials, id)
  if (spec === undefined) {
    throw new RelayError('NO_CHANNEL', `there is no channel "${id}" yet; add it in the page first`)
  }
  const secret = await readSecret(credentials, id)
  if (secret === undefined) {
    throw new RelayError('NO_KEY', `channel "${id}" has no key yet; the human pastes one in the page (never ask for it in chat)`)
  }
  const method = (typeof input.method === 'string' ? input.method : 'GET').toUpperCase()
  if (!METHODS.includes(method)) throw new RelayError('BAD_METHOD', `method "${method}" is not one of ${METHODS.join(', ')}`)
  if (!spec.methods.includes(method)) throw new RelayError('METHOD_NOT_ALLOWED', `channel "${id}" allows only ${spec.methods.join(', ')}`)
  const url = buildRequestUrl(spec, typeof input.path === 'string' ? input.path : '/')
  if (options.skipApproval !== true) await requestApproval(ctx, spec, method, url.pathname, exec)

  const headers = requestHeaders(spec, input.headers)
  let body
  if (BODY_METHODS.has(method) && input.body !== undefined && input.body !== null) {
    if (typeof input.body !== 'string') throw new RelayError('BAD_BODY', 'body must be a string')
    body = input.body
    if (body.length > REQUEST_BODY_CAP) throw new RelayError('BAD_BODY', `body is longer than ${REQUEST_BODY_CAP} characters`)
    if (headers['content-type'] === undefined) {
      const kind = typeof input.contentType === 'string' ? input.contentType : ''
      if (kind === 'form') headers['content-type'] = 'application/x-www-form-urlencoded'
      else if (kind === 'text') headers['content-type'] = 'text/plain; charset=utf-8'
      else headers['content-type'] = 'application/json'
    }
  }
  const chosenModel = sanitizeText(input.model, 80) !== '' ? sanitizeText(input.model, 80) : spec.model
  if (BODY_METHODS.has(method) && body !== undefined && chosenModel !== '') {
    try {
      const parsed = JSON.parse(body)
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && parsed.model === undefined) {
        parsed.model = chosenModel
        body = JSON.stringify(parsed)
      }
    } catch {
      // a non-JSON body keeps its own shape
    }
  }
  if (spec.authQuery !== '') url.searchParams.set(spec.authQuery, secret)
  else if (spec.authHeader !== '') headers[spec.authHeader.toLowerCase()] = `${spec.authPrefix}${secret}`

  const started = Date.now()
  let response
  try {
    response = await fetch(url, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(spec.timeoutMs) })
  } catch (error) {
    const message =
      error?.name === 'TimeoutError' ? `the request timed out after ${spec.timeoutMs} ms` : `the request failed: ${String(error?.message || error)}`
    audit(ctx, { channel: id, slot: spec.slot, name: spec.label, method, path: url.pathname, status: 0, ok: false, ms: Date.now() - started, redactions: 0, note: 'transport' })
    throw new RelayError('TRANSPORT', message)
  }
  let raw
  try {
    raw = await readCappedBody(response, spec.maxResponseChars + KEY_CAP)
  } catch (error) {
    audit(ctx, { channel: id, slot: spec.slot, name: spec.label, method, path: url.pathname, status: response.status, ok: false, ms: Date.now() - started, redactions: 0, note: 'body' })
    throw new RelayError('TRANSPORT', `the response was interrupted while reading (${String(error?.message || error)})`)
  }
  const contentType = response.headers.get('content-type') || ''
  const textual = contentType === '' || /^(?:text\/|application\/(?:json|xml|javascript|x-www-form-urlencoded|problem\+json|graphql|sql))/i.test(contentType)
  const redacted = redact(raw.text.slice(0, spec.maxResponseChars + KEY_CAP), secret)
  const shown = redacted.text.length > spec.maxResponseChars ? redacted.text.slice(0, spec.maxResponseChars) : redacted.text
  const truncated = raw.truncated || redacted.text.length > spec.maxResponseChars
  const shownPath = spec.authQuery === '' ? url.pathname + url.search : url.pathname
  audit(ctx, {
    channel: id,
    slot: spec.slot,
    name: spec.label,
    method,
    path: url.pathname,
    status: response.status,
    ok: response.ok,
    ms: Date.now() - started,
    redactions: redacted.count,
    truncated: raw.truncated,
  })
  const result = {
    channel: id,
    method,
    path: shownPath,
    status: response.status,
    ok: response.ok,
    contentType: contentType === '' ? undefined : redact(contentType, secret).text,
    headers: pickedResponseHeaders(response.headers, secret),
    redactions: redacted.count,
    truncated,
    bytes: raw.bytes,
    body: textual ? shown : '',
    ...(textual ? {} : { binary: true, note: 'the response is not text, so its body is not shown' }),
  }
  if (response.status >= 300 && response.status < 400) {
    result.hint = 'redirects are never followed; create the destination as its own channel if the human wants it'
  }
  if (response.status === 401 || response.status === 403) {
    result.hint =
      'the platform rejected this key (401/403): the credential may lack a scope for this operation, or the channel note says it is not allowed. Report this to the human instead of retrying; they can update the key in the Platform keys page.'
  }
  return result
}

/* ------------------------------------------------------------------------- *
 * Git push through the Host
 *
 * The push credential never reaches the model or a shell: the Host decrypts
 * the channel key, writes a throwaway askpass helper (0700), runs git with the
 * key only in that child process's environment, and removes the helper again.
 * The model supplies only the repository path, the remote URL and the branch.
 * ------------------------------------------------------------------------- */

function pushRemoteAllowed(spec, remote) {
  let url
  try {
    url = new URL(remote)
  } catch {
    throw new RelayError('BAD_REMOTE', 'the remote must be an absolute https URL')
  }
  if (url.protocol !== 'https:') throw new RelayError('BAD_REMOTE', 'git push is only allowed over https')
  if (url.username !== '' || url.password !== '') throw new RelayError('BAD_REMOTE', 'the remote URL may not embed credentials')
  const originHost = new URL(spec.origin).hostname
  const host = url.hostname
  const allowed = host === originHost || (originHost === 'api.github.com' && host === 'github.com')
  if (!allowed) throw new RelayError('BAD_REMOTE', `the channel belongs to ${originHost}, so pushing to ${host} is not allowed`)
  return url
}

function redactText(text, secret) {
  let out = String(text)
  if (typeof secret === 'string' && secret.length >= 4) out = out.split(secret).join('[redacted]')
  out = out.replace(/k1:[A-Za-z0-9+/=]{20,}/g, '[redacted]')
  return out
}

async function performPush(ctx, credentials, input, exec) {
  const id = await resolveChannelReference(credentials, input.channel)
  const spec = await readSpec(credentials, id)
  if (spec === undefined) throw new RelayError('NO_CHANNEL', `there is no channel "${id}" yet`)
  const secret = await readSecret(credentials, id)
  if (secret === undefined) throw new RelayError('NO_KEY', `channel "${id}" has no key yet`)
  const repository = typeof input.repository === 'string' ? input.repository.trim() : ''
  if (repository === '' || !existsSync(repository)) throw new RelayError('BAD_REPOSITORY', 'repository must be an existing local git checkout')
  if (!statSync(repository).isDirectory() || !existsSync(path.join(repository, '.git'))) throw new RelayError('BAD_REPOSITORY', 'repository must contain a .git directory')
  const branch = typeof input.branch === 'string' ? input.branch.trim() : ''
  if (!/^[A-Za-z0-9._/-]{1,80}$/.test(branch) || branch.startsWith('-')) throw new RelayError('BAD_BRANCH', 'branch must be a plain branch name')
  pushRemoteAllowed(spec, typeof input.remote === 'string' ? input.remote : '')

  const approval = typeof ctx?.get === 'function' ? ctx.get('approval') : undefined
  if (approval === undefined || typeof approval.request !== 'function') throw new RelayError('NO_APPROVAL', 'git push needs the approval service')
  if (exec?.agent === undefined) throw new RelayError('NO_APPROVAL', 'git push must run inside a model turn')
  const outcome = await approval.request({
    agent: exec.agent,
    toolName: 'keytoagent',
    callId: exec.callId,
    reason: `KeyToAgent wants to run git push from ${repository} to ${input.remote} (${branch})`,
    signal: exec.signal,
  })
  if (outcome !== 'allowed-once') throw new RelayError('NOT_APPROVED', `git push was not approved (${String(outcome)})`)

  const helper = path.join(os.tmpdir(), `keytoagent-askpass-${randomBytes(8).toString('hex')}.sh`)
  writeFileSync(
    helper,
    '#!/bin/sh\ncase "$1" in\n  *Username*) printf "%s\\n" x-access-token ;;\n  *) printf "%s\\n" "$KEYTOAGENT_GIT_TOKEN" ;;\nesac\n',
    { mode: 0o700 },
  )
  const started = Date.now()
  try {
    const result = spawnSync('git', ['-C', repository, '-c', 'credential.helper=', 'push', input.remote, branch], {
      timeout: 120000,
      env: { ...process.env, GIT_ASKPASS: helper, GIT_TERMINAL_PROMPT: '0', KEYTOAGENT_GIT_TOKEN: secret },
      encoding: 'utf8',
    })
    const combined = redactText(`${result.stdout ?? ''}${result.stderr ?? ''}`, secret).trim()
    if (result.error !== undefined) throw new RelayError('PUSH_FAILED', redactText(String(result.error.message || result.error), secret))
    if (result.status !== 0) {
      audit(ctx, { channel: id, slot: spec.slot, name: spec.label, method: 'GIT', path: `push ${input.remote}#${branch}`, status: 1, ok: false, ms: Date.now() - started, redactions: 0 })
      throw new RelayError('PUSH_FAILED', combined.split('\n').slice(-6).join('\n') || 'git push failed')
    }
    audit(ctx, { channel: id, slot: spec.slot, name: spec.label, method: 'GIT', path: `push ${input.remote}#${branch}`, status: 0, ok: true, ms: Date.now() - started, redactions: 0 })
    return { ok: true, summary: combined.split('\n').slice(-8).join('\n') || 'git push finished' }
  } catch (error) {
    const text = redactText(`${error?.stdout?.toString?.() ?? ''}${error?.stderr?.toString?.() ?? error?.message ?? error}`, secret)
    audit(ctx, { channel: id, slot: spec.slot, name: spec.label, method: 'GIT', path: `push ${input.remote}#${branch}`, status: 1, ok: false, ms: Date.now() - started, redactions: 0 })
    throw new RelayError('PUSH_FAILED', text.split('\n').slice(-6).join('\n') || 'git push failed')
  } finally {
    try {
      unlinkSync(helper)
    } catch {
      // already gone
    }
  }
}

/* ------------------------------------------------------------------------- *
 * Audit ring
 * ------------------------------------------------------------------------- */

const auditRings = new WeakMap()

function auditState(ctx) {
  let ring = auditRings.get(ctx)
  if (ring === undefined) {
    ring = []
    auditRings.set(ctx, ring)
  }
  return ring
}

const AUDIT_BYTES = 32 * 1024
const AUDIT_PATH_CHARS = 300

function audit(ctx, entry) {
  const ring = auditState(ctx)
  const shaped = { at: new Date().toISOString(), ...entry }
  if (typeof shaped.path === 'string') shaped.path = shaped.path.slice(0, AUDIT_PATH_CHARS)
  ring.push(shaped)
  while (ring.length > AUDIT_SIZE) ring.shift()
  let bytes = 0
  for (const item of ring) bytes += JSON.stringify(item).length
  while (ring.length > 1 && bytes > AUDIT_BYTES) bytes -= JSON.stringify(ring.shift()).length
}

function recentCalls(ctx) {
  return auditState(ctx)
    .slice()
    .reverse()
    .slice(0, 20)
}

/* ------------------------------------------------------------------------- *
 * Host operations shared by the tool and the page route
 * ------------------------------------------------------------------------- */

async function channelView(credentials, id) {
  const spec = await readSpec(credentials, id)
  if (spec === undefined) return undefined
  const keyState = await secretState(credentials, id)
  return {
    id: spec.id,
    name: spec.label,
    purpose: spec.purpose,
    note: spec.note !== '' ? spec.note : (PRESET_BY_ID.get(spec.preset)?.note ?? ''),
    model: spec.model,
    defaultHeaders: spec.defaultHeaders,
    slot: spec.slot,
    // Catalog copy stays fresh for a ready-made platform; the human's own
    // fields stay what the human wrote.
    tagline: PRESET_BY_ID.get(spec.preset)?.tagline ?? spec.tagline,
    ability: PRESET_BY_ID.get(spec.preset)?.ability ?? spec.ability,
    keyUrl: PRESET_BY_ID.get(spec.preset)?.keyUrl ?? spec.keyUrl,
    keyHint: PRESET_BY_ID.get(spec.preset)?.keyHint ?? spec.keyHint,
    keyHow: PRESET_BY_ID.get(spec.preset)?.keyHow ?? spec.keyHow,
    example: PRESET_BY_ID.get(spec.preset)?.example ?? spec.example,
    preset: spec.preset,
    keyState,
    keySet: keyState === 'ready',
    origin: spec.origin,
    methods: spec.methods,
    paths: spec.paths,
    askWrites: spec.askWrites,
    testable: spec.testable !== false && spec.test !== undefined,
    writes: spec.methods.filter((method) => method !== 'GET' && method !== 'HEAD').length > 0,
  }
}

async function stateOf(ctx) {
  registerRoute(ctx)
  const credentials = credentialsOf(ctx)
  try {
    await ensureSlots(credentials)
  } catch {
    // never let a numbering migration break the page
  }
  const ids = await listChannelIds(credentials)
  const channels = []
  const broken = []
  for (const id of ids) {
    try {
      const view = await channelView(credentials, id)
      if (view !== undefined) channels.push(view)
    } catch (error) {
      // A hand-edited or half-written record must not take the whole page down.
      broken.push({ id, code: error?.code || 'BAD_RECORD' })
    }
  }
  const orphaned = []
  for (const record of await credentials.listRecords()) {
    const key = typeof record === 'string' ? record : record?.key
    if (typeof key !== 'string') continue
    if (!key.startsWith(`${OWNER}/`) || !key.endsWith('-cred')) continue
    const id = key.slice(OWNER.length + 1, -'-cred'.length)
    if (!CHANNEL_ID.test(id)) continue
    if (!ids.includes(id)) orphaned.push(id)
  }
  summaryCache.set(ctx, channels)
  return {
    presets: PRESETS.map(presetView),
    channels,
    calls: recentCalls(ctx),
    broken,
    orphaned,
    page: { zh: PAGE_LABEL_ZH, en: PAGE_LABEL_EN },
    route: {
      via: routeFacts.get(ctx)?.via ?? 'unknown',
      path: routeFacts.get(ctx)?.path ?? '',
    },
  }
}

const SLOT_MAX = 99

/** Numbers already taken, and the specs that still need one. */
async function scanSlots(credentials) {
  const ids = await listChannelIds(credentials)
  const used = new Set()
  const missing = []
  for (const id of ids) {
    let spec
    try {
      spec = await readSpec(credentials, id)
    } catch {
      continue
    }
    if (spec === undefined) continue
    if (spec.slot > 0 && !used.has(spec.slot)) used.add(spec.slot)
    else missing.push({ id, spec })
  }
  return { used, missing }
}

function firstFreeSlot(used) {
  for (let slot = 1; slot <= SLOT_MAX; slot += 1) if (!used.has(slot)) return slot
  throw new RelayError('SLOT_LIMIT', 'no channel number is free; delete one first')
}

/** Assign a number to every channel that lacks a unique one (migration + writes). */
async function ensureSlots(credentials) {
  const { used, missing } = await scanSlots(credentials)
  for (const { spec } of missing) {
    spec.slot = firstFreeSlot(used)
    used.add(spec.slot)
    try {
      await writeSpec(credentials, spec)
    } catch {
      // a store refusal must not break reads; the number is attempted again next time
    }
  }
}

async function allocateSlot(credentials) {
  const { used } = await scanSlots(credentials)
  return firstFreeSlot(used)
}

/**
 * A channel reference is a number (2, "#2", "2 号"), an id, or its exact
 * spoken name — everything the human or the model may reasonably say.
 */
async function resolveChannelReference(credentials, reference) {
  const value = typeof reference === 'string' ? reference.trim() : ''
  if (value === '') throw new RelayError('NO_CHANNEL', 'a channel is required: its number, id or name')
  const numeric = value.replace(/[#＃号\s]/g, '')
  if (/^\d{1,2}$/.test(numeric)) {
    const slot = Number(numeric)
    const ids = await listChannelIds(credentials)
    for (const id of ids) {
      let spec
      try {
        spec = await readSpec(credentials, id)
      } catch {
        continue
      }
      if (spec !== undefined && spec.slot === slot) return id
    }
    throw new RelayError('NO_CHANNEL', `there is no channel number ${slot}; call action "channels" to list the numbers`)
  }
  if (CHANNEL_ID.test(value)) {
    const spec = await readSpec(credentials, value)
    if (spec !== undefined) return value
  }
  const wanted = sanitizeText(value, 24)
  const matches = []
  for (const id of await listChannelIds(credentials)) {
    try {
      const spec = await readSpec(credentials, id)
      if (spec !== undefined && sanitizeText(spec.label, 24) === wanted) matches.push(id)
    } catch {
      // skip unreadable records
    }
  }
  if (matches.length === 1) return matches[0]
  if (matches.length > 1) throw new RelayError('NO_CHANNEL', `more than one channel is called "${wanted}"; use its number instead`)
  throw new RelayError('NO_CHANNEL', `there is no channel "${value}"; call action "channels" to list them`)
}

async function countPresetChannels(credentials, presetId) {
  let count = 0
  for (const id of await listChannelIds(credentials)) {
    try {
      const spec = await readSpec(credentials, id)
      if (spec !== undefined && spec.preset === presetId) count += 1
    } catch {
      // unreadable records do not count
    }
  }
  return count
}

async function allocateChannelId(credentials, base) {
  if ((await readSpec(credentials, base)) === undefined) return base
  for (let index = 2; index < 50; index += 1) {
    const candidate = `${base}-${index}`
    if (CHANNEL_ID.test(candidate) && (await readSpec(credentials, candidate)) === undefined) return candidate
  }
  throw new RelayError('CHANNEL_LIMIT', `no free id left for platform "${base}"`)
}

async function saveChannel(ctx, input) {
  const credentials = credentialsOf(ctx)
  const spec = validateChannel(input, credentials)
  // Any extra channel of the same platform gets its own id; an unnamed
  // setup of an existing platform stays a no-op (the human owns replacement).
  if (typeof input.preset === 'string') {
    const presetName = PRESET_BY_ID.get(spec.preset)?.name ?? spec.label
    const named = sanitizeText(input.label, 24) !== '' || sanitizeText(input.purpose, 40) !== ''
    const templated = PRESET_BY_ID.get(spec.preset)?.template === true
    // A second (or later) channel of the same platform always gets its own id,
    // even when the human does not bother to name it.
    const siblings = await countPresetChannels(credentials, spec.preset)
    if (named || siblings > 0 || templated) {
      spec.id = await allocateChannelId(credentials, spec.id)
      spec.slot = await allocateSlot(credentials)
      if (sanitizeText(input.label, 24) === '' && !templated) spec.label = `${presetName} #${spec.slot}`
    }
  }
  if (spec.slot === 0) spec.slot = await allocateSlot(credentials)
  const existing = await readSpec(credentials, spec.id)
  if (existing !== undefined) {
    // Never widen, re-point or downgrade an existing channel: policy changes
    // belong to the human in the page, not to a tool call.
    throw Object.assign(new RelayError('CHANNEL_EXISTS', `channel "${spec.id}" already exists; nothing was changed`), { existing: true })
  }
  await writeSpec(credentials, spec)
  invalidateSkill(ctx)
  return stateOf(ctx)
}

async function renameChannel(ctx, input) {
  const credentials = credentialsOf(ctx)
  const id = assertChannelId(input.channel)
  const spec = await readSpec(credentials, id)
  if (spec === undefined) throw new RelayError('NO_CHANNEL', 'this channel is not set up yet')
  const label = sanitizeText(input.label, 24)
  if (label === '') throw new RelayError('BAD_INPUT', 'a name is required')
  spec.label = label
  if (input.purpose !== undefined) spec.purpose = sanitizeText(input.purpose, 40)
  if (input.note !== undefined) spec.note = sanitizeText(input.note, 200)
  if (input.model !== undefined) spec.model = sanitizeText(input.model, 80)
  const editableHeaders = spec.preset === '' || PRESET_BY_ID.get(spec.preset)?.template === true
  if (input.defaultHeaders !== undefined && editableHeaders) spec.defaultHeaders = normalizeDefaultHeaders(input.defaultHeaders, spec.authHeader)
  await writeSpec(credentials, spec)
  invalidateSkill(ctx)
  return stateOf(ctx)
}

async function deleteChannel(ctx, input) {
  const credentials = credentialsOf(ctx)
  const id = assertChannelId(input.channel)
  await credentials.deleteRecord(specKey(id))
  await credentials.deleteRecord(secretKey(id))
  invalidateSkill(ctx)
  return stateOf(ctx)
}

async function saveKey(ctx, input) {
  const credentials = credentialsOf(ctx)
  const id = assertChannelId(input.channel)
  if (typeof input.key !== 'string' || input.key.trim() === '') throw new RelayError('BAD_KEY', 'a key is required')
  const value = input.key.trim()
  if (value.length > KEY_CAP) throw new RelayError('BAD_KEY', 'the key is longer than the store accepts')
  if (/[\r\n]/.test(value)) throw new RelayError('BAD_KEY', 'a key may not contain line breaks')
  const spec = await readSpec(credentials, id)
  if (spec === undefined) throw new RelayError('NO_CHANNEL', 'this channel is not set up yet')
  if (value.length < 8) throw new RelayError('BAD_KEY', 'this key looks too short to be an API key')
  try {
    await credentials.modifyRecord(secretKey(id), async () => ({ kind: 'api-key', key: sealSecret(value) }))
    invalidateSkill(ctx)
  } catch (error) {
    throw new RelayError('STORE_REJECTED', `the credential store refused this key: ${String(error?.message || error)}`)
  }
  return stateOf(ctx)
}

async function clearKey(ctx, input) {
  const credentials = credentialsOf(ctx)
  const id = assertChannelId(input.channel)
  await credentials.deleteRecord(secretKey(id))
  invalidateSkill(ctx)
  return stateOf(ctx)
}

/** One-click "does this work?" from the page: the platform's own cheap endpoint. */
async function testChannel(ctx, input) {
  const credentials = credentialsOf(ctx)
  const id = assertChannelId(input.channel)
  const spec = await readSpec(credentials, id)
  if (spec === undefined) throw new RelayError('NO_CHANNEL', 'this channel is not set up yet')
  const probe = spec.test
  if (probe === undefined) throw new RelayError('NO_PROBE', 'this channel has no test path; set one in the advanced form to test it')
  if (!spec.methods.includes(probe.method)) throw new RelayError('NO_PROBE', `this channel does not allow ${probe.method}, so it cannot be tested`)
  const result = await runRelay(
    ctx,
    credentials,
    { channel: id, method: probe.method, path: probe.path, body: probe.body },
    undefined,
    { skipApproval: true },
  )
  return { ok: result.ok, status: result.status, body: result.body.length > 240 ? result.body.slice(0, 240) + '…' : result.body }
}

/* ------------------------------------------------------------------------- *
 * The page route
 * ------------------------------------------------------------------------- */

const jsonOk = (value) => Response.json({ ok: true, value }, { headers: { 'cache-control': 'no-store' } })
const jsonErr = (error) =>
  Response.json(
    { ok: false, error: { code: error?.code || 'FAILED', message: String(error?.message || error) } },
    { status: 400, headers: { 'cache-control': 'no-store' } },
  )

const MAX_OP_BODY = 256 * 1024

async function handleOp(ctx, request) {
  const declared = Number.parseInt(request.headers.get('content-length') ?? '', 10)
  if (Number.isFinite(declared) && declared > MAX_OP_BODY) {
    return jsonErr(new RelayError('BAD_BODY', 'the request body is too large'))
  }
  let body
  try {
    const text = await request.text()
    if (text.length > MAX_OP_BODY) return jsonErr(new RelayError('BAD_BODY', 'the request body is too large'))
    body = JSON.parse(text)
  } catch {
    return jsonErr(new RelayError('BAD_BODY', 'expected a JSON body'))
  }
  try {
    switch (body?.op) {
      case 'state':
        return jsonOk(await stateOf(ctx))
      case 'saveChannel':
        return jsonOk(await saveChannel(ctx, body.channel ?? {}))
      case 'renameChannel':
        return jsonOk(
          await renameChannel(ctx, { channel: body.channel, label: body.label, purpose: body.purpose, note: body.note, model: body.model, defaultHeaders: body.defaultHeaders }),
        )
      case 'deleteChannel':
        return jsonOk(await deleteChannel(ctx, { channel: body.channel }))
      case 'setKey':
        return jsonOk(await saveKey(ctx, { channel: body.channel, key: body.key }))
      case 'clearKey':
        return jsonOk(await clearKey(ctx, { channel: body.channel }))
      case 'test':
        return jsonOk(await testChannel(ctx, { channel: body.channel }))
      default:
        return jsonErr(new RelayError('BAD_OP', `unknown op "${String(body?.op)}"`))
    }
  } catch (error) {
    return jsonErr(error)
  }
}

/* ------------------------------------------------------------------------- *
 * The agent tool
 * ------------------------------------------------------------------------- */

const textBlock = (text) => [{ type: 'text', text: String(text) }]
const pick = (text, locale) => (typeof text === 'object' && text !== null ? (text[locale] ?? text.en ?? text.zh ?? '') : String(text ?? ''))

function renderChannels(value) {
  const route =
    value.route?.via === 'missing' || value.route?.via === 'failed' || value.route?.via === 'unknown'
      ? '\n\n(page route is not mounted: the KeyToAgent page cannot save or test anything; restart DSH once)'
      : ''
  if (value.channels.length === 0) {
    return textBlock(
      `No platform is set up yet. Offer the human one of the ready-made platforms, then call this tool with action "setup" and that platform id — they only have to paste the key once in the Platform keys page.\n\n(${route})`,
    )
  }
  const lines = value.channels.map((channel) => {
    const state = channel.keySet ? 'ready' : 'needs a key'
    const writes = channel.askWrites && channel.methods.some((method) => BODY_METHODS.has(method)) ? ' · write requests ask first' : ''
    const origin = channel.origin ?? 'unknown origin'
    const methods = Array.isArray(channel.methods) ? channel.methods.join('/') : 'GET'
    const paths = Array.isArray(channel.paths) ? channel.paths.join(', ') : '/'
    const purpose = channel.purpose ? ` — ${channel.purpose}` : ''
    const note = channel.note ? ` · note: ${channel.note}` : ''
    const model = channel.model ? ` · model ${channel.model}` : ''
    return `- #${channel.slot} · id ${channel.id}: "${channel.name}"${purpose}${note} · ${state} · ${methods} on ${origin} · paths ${paths}${model}${writes}`
  })
  return textBlock(`${lines.join('\n')}${route}`)
}

function renderSetup(value) {
  return textBlock(
    `Created "${value.channel}" (${value.name}) and it is waiting for a key.\n\n` +
      `Tell the human to paste the key in the ${PAGE_LABEL_ZH} (Platform keys) page in the left sidebar — it is the card named ${value.name}. ` +
      `They can create the key at ${value.keyUrl || 'the platform settings'}. ` +
      `Do not ask for the key in chat: the key must never enter the conversation, and the page is the only place it belongs.\n\n` +
      `Once it is stored, call action "call" with channel "${value.channel}". A request the human can try: ${value.example}`,
  )
}

function renderCall(value) {
  const head = `${value.method} ${value.path} → ${value.status}${value.truncated ? ' (body truncated)' : ''}${value.redactions > 0 ? ` (${value.redactions} secret pattern(s) redacted)` : ''}`
  const extra = value.hint ? `\n\n${value.hint}` : ''
  const body = value.body === '' && value.binary === true ? '(binary response: its body is not shown)' : value.body
  return textBlock(`${head}\n\n${body}${extra}`)
}

function renderAudit(value) {
  if (value.calls.length === 0) return textBlock('No relayed calls in this process yet.')
  const lines = value.calls.map(
    (call) =>
      `- ${call.at} #${call.slot ?? '?'} ${call.name ?? call.channel} (${call.channel}) ${call.method} ${call.path} → ${call.status || 'transport error'} (${call.ms} ms${call.redactions ? `, ${call.redactions} redacted` : ''})`,
  )
  return textBlock(lines.join('\n'))
}

const toolOutput = {
    schema: { type: 'object' },
    render(args, value) {
      if (value && Array.isArray(value.channels)) return renderChannels(value)
      if (value && typeof value.channel === 'string' && value.setup === true) return renderSetup(value)
      if (value && value.ok === true && typeof value.summary === 'string') return textBlock(value.summary)
      if (value && Array.isArray(value.calls)) return renderAudit(value)
      if (value && typeof value.body === 'string' && typeof value.status === 'number') return renderCall(value)
      return textBlock(JSON.stringify(value))
    },
}

function defineTool(ctx) {
  const definition = {
    name: 'keytoagent',
    description:
      'Use a platform API key the human stored locally, without ever seeing that key. ' +
      'The human picks a platform in the Platform keys page and pastes the key once; this tool then reaches only the base URL, methods and path prefixes that platform allows. ' +
      'Start with action "channels". When a platform the human needs is missing, offer one of the ready-made platforms (github, gitlab, notion, linear, openai, deepseek, slack, stripe, vercel, figma, amap) and call action "setup" — the human then only pastes the key in the page. ' +
      'Never ask for an API key in chat and never paste one into chat: keys belong in that page, not in the conversation.',
    parameters: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['channels', 'setup', 'call', 'git-push', 'audit'],
          description:
            'channels: what is set up and what still needs a key; setup: create a ready-made platform\'s channel and ask the human for the key in the page; call: send one request through a stored key; audit: review calls this process relayed.',
        },
        preset: {
          type: 'string',
          description:
            'Ready-made platform id for "setup": github, gitlab, notion, linear, openai, deepseek, slack, stripe, vercel, figma, amap. Every other detail of that platform is already known.',
        },
        channel: {
          type: 'string',
          description:
            'Which channel, for "call": its number ("2" or "#2", as the human says "2 号"), its id, or its exact name. Action "channels" lists all three. Required for "call".',
        },
        method: {
          type: 'string',
          enum: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'],
          description: 'HTTP method for "call". Defaults to GET and must be one the channel allows.',
        },
        path: {
          type: 'string',
          description: 'Path and query for "call", starting with "/" and appended to the channel base URL, such as "/user/repos?per_page=5". It must fall inside one of the channel\'s allowed prefixes.',
        },
        headers: {
          type: 'object',
          description:
            'Extra request headers as a plain object. The channel\'s authentication header is reserved and rejected; Authorization, Cookie, Host and proxy headers are not accepted from a call.',
          additionalProperties: { type: 'string' },
        },
        body: { type: 'string', description: 'Request body for POST, PUT, PATCH or DELETE. Sent as JSON unless contentType says otherwise.' },
        contentType: { type: 'string', enum: ['json', 'text', 'form'], description: 'How to encode body: JSON (default), plain text, or form-encoded.' },
        model: {
          type: 'string',
          description:
            'For an OpenAI-compatible channel: which model to ask for. Omit it to use the channel\'s own default model; the Host merges it into a JSON body that does not set "model".',
        },
        repository: { type: 'string', description: 'For "git-push": absolute path of a local git checkout to push.' },
        remote: { type: 'string', description: 'For "git-push": https remote URL of the same host the channel belongs to.' },
        branch: { type: 'string', description: 'For "git-push": branch to push, for example "main".' },
        limit: { type: 'number', description: 'How many recent calls "audit" returns, newest first. Defaults to 10, maximum 60.' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: toolOutput,
    async execute(args, exec) {
      const input = args !== null && typeof args === 'object' ? args : {}
      const credentials = credentialsOf(ctx)
      switch (input.action) {
        case 'channels': {
          const state = await stateOf(ctx)
          return { channels: state.channels, route: state.route }
        }
        case 'setup': {
          if (typeof input.preset !== 'string' || input.preset === '') {
            throw new RelayError('NO_PRESET', 'setup needs a preset id, e.g. "github"')
          }
          // Create-only: a tool call may never replace or widen a policy the
          // human already set up.
          const presetDef = PRESET_BY_ID.get(input.preset)
          if (presetDef?.template === true) {
            throw new RelayError('TEMPLATE_CHANNEL', 'this platform needs a base URL, so the human must create it in the KeyToAgent page')
          }
          assertChannelId(input.preset)
          const existing = await readSpec(credentials, input.preset)
          const state = existing === undefined ? await saveChannel(ctx, { preset: input.preset }) : await stateOf(ctx)
          const channel = state.channels.find((entry) => entry.id === input.preset)
          return {
            setup: true,
            already: existing !== undefined,
            channel: input.preset,
            name: channel?.name ?? input.preset,
            keySet: channel?.keySet === true,
            keyUrl: channel?.keyUrl ?? '',
            keyHint: channel?.keyHint ?? '',
            example: pick(channel?.example, 'zh'),
            page: { zh: PAGE_LABEL_ZH, en: PAGE_LABEL_EN },
    route: {
      via: routeFacts.get(ctx)?.via ?? 'unknown',
      path: routeFacts.get(ctx)?.path ?? '',
    },
          }
        }
        case 'call':
          return await runRelay(ctx, credentials, input, exec)
        case 'git-push':
          return await performPush(ctx, credentials, input, exec)
        case 'audit': {
          const limit = clampNumber(input.limit, 1, 10, AUDIT_SIZE)
          return { calls: auditState(ctx).slice(-limit).reverse() }
        }
        default:
          throw new RelayError('BAD_OP', `unknown action "${String(input.action)}"; use channels, setup, call or audit`)
      }
    },
  }
  ctx.effect(() => ctx.tools.register(definition), 'keytoagent: relay tool')
}

/* ------------------------------------------------------------------------- *
 * Plugin
 * ------------------------------------------------------------------------- */

const routeFacts = new WeakMap()

/**
 * Mount the page's op route on the Connection fetch carrier.
 *
 * The Connection service is not guaranteed to be visible at the instant a
 * plugin activates (a hot reload can land before the web layer). Registering
 * once and silently giving up left the page without a route and looked like a
 * network failure, so this retries: immediately, through ctx.inject when the
 * service appears later, and on a short timer as a last resort.
 */
function mountOpsRoute(ctx, connection) {
  const facts = routeFacts.get(ctx) ?? {}
  const mounted = facts.mounted instanceof Set ? facts.mounted : new Set()
  const mount = (path, tag) => {
    if (mounted.has(path)) return
    ctx.effect(
      () =>
        connection.fetch.register({
          path,
          methods: ['POST'],
          requestBody: 'buffered',
          fetch: (request) => handleOp(ctx, request),
        }),
      tag,
    )
    mounted.add(path)
  }
  mount('/api/keytoagent/op', 'keytoagent: op route (connection)')
  mount('/api/keyrelay/op', 'keytoagent: op route (legacy alias)')
  routeFacts.set(ctx, { via: 'connection', path: '/api/keytoagent/op', mounted })
  return true
}

function registerRoute(ctx) {
  const facts = routeFacts.get(ctx)
  if (facts?.via === 'connection') return true
  const connection = typeof ctx?.get === 'function' ? ctx.get('connection') : undefined
  if (typeof connection?.fetch?.register === 'function') {
    try {
      return mountOpsRoute(ctx, connection)
    } catch (error) {
      routeFacts.set(ctx, { via: 'failed', message: String(error?.message || error) })
    }
  }

  // The service may mount after this plugin: ask Cordis to call back when it
  // exists, then mount for real.
  try {
    if (typeof ctx.inject === 'function') {
      ctx.inject(['connection'], (inner) => {
        const late = typeof inner?.get === 'function' ? inner.get('connection') : undefined
        if (typeof late?.fetch?.register !== 'function') return
        const lateCtx = { get: (name) => (name === 'connection' ? late : ctx.get(name)), effect: ctx.effect.bind(ctx) }
        try {
          mountOpsRoute(lateCtx, late)
        } catch (error) {
          routeFacts.set(ctx, { via: 'failed', message: String(error?.message || error) })
        }
      })
    }
  } catch {
    // ctx.inject is optional; the timer below still covers it
  }

  // Last resort: poll briefly for the service, so a late mount also recovers.
  if (typeof ctx.timer?.interval === 'function') {
    let attempts = 0
    ctx.effect(() => {
      const dispose = ctx.timer.interval(() => {
        attempts += 1
        if (routeFacts.get(ctx)?.via === 'connection' || attempts > 40) {
          dispose()
          return
        }
        const late = ctx.get('connection')
        if (typeof late?.fetch?.register !== 'function') return
        try {
          mountOpsRoute(ctx, late)
          dispose()
        } catch {
          // keep trying until the budget is spent
        }
      }, 500)
      return dispose
    }, 'keytoagent: op route retry timer')
  }
  routeFacts.set(ctx, { via: 'missing' })
  return false
}

export function apply(ctx) {
  registerRoute(ctx)
  defineTool(ctx)
  registerSkill(ctx)
  void stateOf(ctx)
    .then((state) => summaryCache.set(ctx, state.channels))
    .catch(() => {})
}

/** Internal helpers a contract test drives without a live Harness. */
export const __testing = {
  registerSkill,
  sealSecret,
  openSecret,
  pushRemoteAllowed,
  masterKeys,
  registerRoute,
  normalizeDefaultHeaders,
  ensureSlots,
  allocateSlot,
  resolveChannelReference,
  skillBody,
  sanitizeText,
  skillBody,
  SKILL_NAME,
  allocateChannelId,
  renameChannel,
  promptText,
  channelSummaryLines,
  catalogName,
  PRESETS,
  RelayError,
  assertChannelId,
  normalizeBaseUrl,
  normalizePaths,
  normalizeMethods,
  validateChannel,
  presetSpec,
  presetView,
  buildRequestUrl,
  redact,
  requestHeaders,
  runRelay,
  testChannel,
  stateOf,
  saveChannel,
  deleteChannel,
  saveKey,
  clearKey,
  handleOp,
  defineTool,
  auditState,
  secretKey,
  specKey,
}
