# KeyToAgent

> 给 Agent 能力，不给 Agent 凭证。钥匙留在这台机器上，模型只拿到"通道编号"。

KeyToAgent 是 DeepSeek Harness（DSH）的一个插件：它让人把第三方 API key（GitHub、Notion、大模型接口……）存在本机，然后由一个 **Host 侧的中转器**代替模型去发请求——模型只会说"用 2 号通道、POST /user/repos、body 是这些"，永远接触不到 key 本身。

这份 README 讲的是**机制本身**：key 存放在哪、谁在读、每一步校验什么、什么威胁防得住、什么防不住。所有描述都对应仓库里的实际代码，并给出可对照的实例。

---

## 1. 三个角色

```
┌─────────────┐   ① 只传通道号/方法/路径/body    ┌──────────────────────────┐   ④ 出网请求（带 key）   ┌────────────┐
│   模型（LLM） │ ─────────────────────────────▶ │   Host 进程（本机，DSH）    │ ─────────────────────▶ │  平台 API   │
│  只能思考     │                                │  · 解析策略 / 解密 key      │                        │  GitHub 等  │
│  不会拿到 key │ ◀───────────────────────────── │  · 注入 Authorization 头    │ ◀───────────────────── │            │
└─────────────┘   ⑤ 脱敏后的响应（无 key）        │  · 审计 + 审批 + 脱敏       │   ④ 平台返回响应        └────────────┘
                                                └──────────────────────────┘
                                                          ▲
   ② 浏览器（你）：填钥匙、定策略                             │ ③ 凭证记录（加密后落盘）
   └───────────────────────────────────────────────────────┘
```

- **模型**只负责"决定做什么"，它看到的是通道编号、允许的路径列表、响应内容（已脱敏）。
- **Host** 才是"动手的人"：它读凭证、解密、拼 HTTP 请求、注入 header、发网、收响应。
- **你（浏览器）**是唯一能写 key 和定义通道策略的人。

一句话：**key 是执行的输入，不是推理的输入**。模型不需要它，API 也不需要模型手里有它。

---

## 2. 一次真实请求的完整时序

场景：`帮我在 GitHub 上建一个叫 demo123 的私有仓库`。

### ① 模型发出的工具调用（进会话日志的全部内容）

```json
{
  "name": "keytoagent",
  "arguments": {
    "action": "call",
    "channel": "2",
    "method": "POST",
    "path": "/user/repos",
    "body": "{\"name\":\"demo123\",\"private\":true}"
  }
}
```

注意：**没有 key，也没有域名**。域名固定在通道里，模型改不了；key 根本不在参数空间里。

### ② Host 做的事（模型看不见）

1. `channel: "2"` → 解析到 id `github-2`（支持编号 / id / 名字，见 §6）。
2. 读 `keyrelay/github-2-spec` 记录：`origin=https://api.github.com`、`methods=[GET,POST]`、`paths=[/user,/users,/repos,…]`、`askWrites=true`。
3. 读 `keyrelay/github-2-cred` 记录：值是 `k1:<密文>`，用包裹密钥**在 Host 内存里解出 key**。
4. 校验：method 在允许集合里、`/user/repos` 落在路径前缀内、请求体 ≤64 KiB。
5. 因为 `askWrites=true`，先向**你**请求一次审批（一次授权只管这一次）。
6. 拼请求头：`Authorization: Bearer <key>`（这一行由 Host 生成，调用方不能自带）。
7. `POST https://api.github.com/user/repos`，**不跟随重定向**，超时 15 s。

### ③ GitHub 收到的

```http
POST /user/repos HTTP/1.1
Host: api.github.com
Authorization: Bearer <只有 Host 知道的 key>
Content-Type: application/json

{"name":"demo123","private":true}
```

### ④ 回到模型的内容（已脱敏）

```
POST /user/repos → 201

{"full_name":"ZERO4OREZ/demo123","private":true,"html_url":"https://github.com/…"}
```

### ⑤ 各环节到底有没有 key

| 位置 | 有 key 吗 |
|---|---|
| 你的输入 | 没有 |
| 工具调用参数 | **没有** |
| 会话日志（DSH 持久化的 JSONL） | **没有** |
| 模型上下文 | **没有** |
| 页面状态（`/api/keytoagent/op` 返回值） | 没有（只有 `keySet: true/false`） |
| Host 内存（解密后到出网前的几毫秒） | **有** |
| 出网请求头 | **有** |
| `~/.dsh/.credentials.yaml` | 只有 `k1:` 密文（见 §5） |
| macOS Keychain | 只有包裹密钥（加密 key 的 key） |

---

## 3. 通道是什么（唯一的授权单位）

一个通道 = **一个平台 + 一组策略 + 一把 key + 可选的编号/名字/备注**。

| 字段 | 作用 | 例子 |
|---|---|---|
| `id` | 内部唯一标识 | `github`、`github-2` |
| `slot` | 给人用的稳定编号 | `#1`、`#2`（删除后空出的号会被复用） |
| `label` | 人和 Agent 都能叫的名字 | `工作 GitHub` |
| `note` | 备注：这把 key 能干什么、不能干什么 | `只能读仓库，不能建仓库（实测 403）` |
| `baseUrl` / `origin` | 固定的目标 | `https://api.github.com` |
| `methods` | 允许的方法 | `GET, POST` |
| `paths` | 允许的路径前缀 | `/user, /users, /repos, …` |
| `defaultHeaders` | 每个请求都带的非机密头 | `Notion-Version: 2022-06-28` |
| `model` | OpenAI 兼容接口的默认模型 | `gpt-4o-mini` |
| `askWrites` | 写操作是否逐次审批 | `true` |

**一个平台可以有多条通道**（不同账号、不同作用域、不同用途的 key 都行），彼此只靠编号/名字区分。

### 预置：Gitee（码云）

| 项 | 值 |
|---|---|
| base URL | `https://gitee.com/api/v5` |
| 鉴权 | `access_token` **查询参数**（Host 自动附加，结果里已脱敏；调用方不能自带） |
| 方法 | `GET`、`POST`、`PUT`（写方法逐次审批） |
| 路径 | `/api/v5` 下的全部路径（origin 锁在 `gitee.com`） |
| 令牌 | Gitee → 设置 → **私人令牌**，勾选 `projects`（读仓库、写仓库、建仓库都需要） |
| 连接测试 | `GET /user` |
| 建仓库 | `POST /user/repos`（body：`{"name":"demo","private":true}`） |
| 推代码 | `git-push` 允许推到 `gitee.com`（同源 https） |

示例：`用 /key-channel 2 号通道，帮我在 Gitee 上建一个叫 demo 的私有仓库`

### 用例：一条"大模型接口"通道

页面首页第一张卡「大模型接口（OpenAI 兼容）」只问四件事：**服务地址、钥匙、默认模型、默认请求头（可选）**。方法、`/v1` 路径、`Authorization: Bearer` 都已预置。

模型调用时只需要给业务字段：

```json
{
  "action": "call",
  "channel": "3",
  "method": "POST",
  "path": "/v1/chat/completions",
  "body": "{\"messages\":[{\"role\":\"user\",\"content\":\"把这封邮件写正式一点\"}]}"
}
```

Host 会把通道里的 `model` 合并进 JSON body：

```json
{"messages":[…],"model":"gpt-4o-mini"}
```

（调用方用 `model` 参数可临时覆盖；body 里自己写了 `model` 则不覆盖。）

---

## 4. 策略引擎：模型能做什么，由 Host 强制

模型给的所有东西都要过 Host 的校验，**没有一条靠"模型自觉"**：

| 攻击/越界 | Host 的行为 | 代码位置 |
|---|---|---|
| 传绝对 URL、`//host`、`\`、控制字符 | 拒绝 | `buildRequestUrl` |
| `%2e%2e`、`%2f`、`%5c`、`%c0%ae`、`%00`、全角分隔符、`;` | 拒绝（先解码再校验） | `assertPathSegments` |
| 路径跑出通道前缀 | 拒绝，且**不发请求** | `pathAllowed` |
| 方法不在白名单 | 拒绝 | `runRelay` |
| 自带 `Authorization` / `Cookie` / `Host` | 拒绝 | `requestHeaders` + 黑名单 |
| `X-HTTP-Method-Override`、`X-Original-URL`、`X-Rewrite-URL`、`X-Forwarded-*` | 拒绝（防止"批准的 POST 变成 DELETE"） | 同上 |
| 请求头 CRLF / NUL 注入 | 拒绝 | 同上 |
| 用 `setup` 覆盖已有通道（放宽路径/关审批） | 拒绝：`setup` 只新建，同名返回"已存在" | `setup` |
| 自定义同名平台抢占旧 key | 拒绝：建平台查重 | `saveChannel` |
| 3xx 跳转 | **不跟随**，只报告状态与 Location | `redirect:'manual'` |
| 慢响应 | 超时，转成 `TRANSPORT` 友好错误 | `AbortSignal.timeout` |
| 二进制响应灌进上下文 | 不内联（`binary: true`） | content-type 判定 |

### 返回内容的脱敏

- 先脱敏、后截断（避免"key 正好跨在 6000 字边界"漏出前缀）；
- 匹配形态：原文、`encodeURIComponent` 编码、base64/base64url、hex；
- 通用密钥形态（`sk-…`、`ghp_…`、`github_pat_…`、`xox…`、`AIza…`…）一律打码并计数；
- `content-type`、白名单响应头、`Location` 同样脱敏；
- 结果里带 `redactions` 计数，模型知道"有东西被打码了"，但看不到原文。

例：平台把 key 回显在响应里时，模型看到的是

```
Authorization: Bearer «redacted:channel-key»
```

---

## 5. 落盘与加密：文件里没有明文 key

通道 key 写入 DSH 凭证库之前，先用 **AES-256-GCM** 密封：

```
记录值 = "k1:" + base64( iv(12 字节) || authTag(16 字节) || 密文 )
```

凭证文件里大致长这样（示意；`spec` 是非机密策略，`cred` 是密文）：

```yaml
records:
  keyrelay/github-2-spec:
    kind: grant
    payload:
      id: github-2
      label: GitHub #2
      origin: https://api.github.com
      methods: [GET, POST]
      paths: [/user, /users, /repos, /orgs, /search, /repositories]
      askWrites: true
      slot: 2
  keyrelay/github-2-cred:
    kind: api-key
    key: "k1:iLhN3rUQ14FBvK6wIx6aal9xV+9BPt2klZJgLJQIEh7jiroETaj+LkwL8422dLiva…"
```

### 包裹密钥放在哪

优先级从高到低：

1. 环境变量 `KEYTOAGENT_MASTER_KEY`（仅测试用）；
2. **macOS Keychain**（服务名 `keytoagent-master`，账号是你的系统用户名）；
3. `$DSH_HOME/.keytoagent-master`（0600，仅当 Keychain 不可用时创建）。

首次运行生成 32 字节随机密钥；旧版本写下的明文记录在**首次使用时自动重封**（`readSecret` 里的迁移分支），页面状态不变。

> ⚠️ **回退警告**：密封后的记录只有本版本及以后能解开。**不要把代码退回密封之前的版本**——旧版本会把密文当明文发出去（平台返回 401）。必须回退时，先在页面重新粘一次 key。

`git-push` 之后实测的凭证文件：明文 `ghp_`/`github_pat_` 出现次数为 **0**，`k1:` 记录 **2** 条，包裹密钥在 Keychain（没有 fallback 文件）。

---

## 6. Agent 怎么知道有哪些通道：`key-channel` skill

插件注册了一个**动态 skill** `key-channel`：它出现在每个会话的 skill 目录里；模型加载它时，内容按当前状态实时生成（任何增删改都会让目录缓存失效）。

加载后模型看到的（真实输出）：

```markdown
# Key channels (KeyToAgent)

- #1 · id `github` · "GitHub" — 组织 A，只读 · GitHub · ready
  - the human noted: 只能读仓库/Issue，不能建仓库；建仓库需要 token 的 Administration 写权限（实测 403）
  - origin https://api.github.com
  - methods GET, POST, write requests ask the human first
  - paths /user, /users, /repos, /orgs, /search, /repositories
- #2 · id `github-2` · "GitHub #2" · GitHub · ready
  - origin https://api.github.com
  - methods GET, POST, write requests ask the human first
  - paths /user, /users, /repos, /orgs, /search, /repositories

## Rules
- Never ask for an API key …
- One platform may hold several channels. Match the number, quoted name or id; if two fit and
  the human did not name one, ask which channel — never guess.
- A channel note records what the human knows this key may do. Respect it …
```

### 用户怎么说

四种叫法都行，卡片的「填入对话框」会原样写一句 **`用 /key-channel 1 号通道`** 到输入框：

- 编号：`用 /key-channel 2 号通道，建个仓库`
- 名字：`用「工作 GitHub」看一下组织 A 的仓库`
- id：`用 github-2`
- 不点名：只有一条直接用；多条且都能满足时，Agent 会先问你要哪一条（不许猜）。

### 备注（note）为什么重要

备注是**人告诉 Agent 的能力边界**。GitHub token 只有只读权限时会返回 403，插件把 403 变成明确提示（"凭据可能缺少 scope，不要重试"），备注则提前阻止模型"以为能建仓库"。

---

## 7. 谁能写 key：页面路由只认你本人

`POST /api/keytoagent/op`（保留 `/api/keyrelay/op` 兼容旧缓存页）由 DSH 连接层把关：

- 必须有 **owner 浏览器的签名 cookie**（`HttpOnly; SameSite=Strict`）；
- `createSharedFetchHandler` 对精确 fetch 路由要求 `peer.principal.kind === 'owner'`；
- Host/Origin fence 拒绝跨站请求与 DNS rebinding。

所以：**模型和工具调用无法触达这条路由**。key 从输入框到凭证库的那条路径绕开了模型。

---

## 8. Host 侧 `git-push`：密文之后怎么推代码

key 密封后，shell 的临时 askpass 脚本再也拿不到明文（这正是加密的目的）。所以推送做在 Host 里：

```json
{
  "action": "git-push",
  "channel": "2",
  "repository": "/Users/you/code/keyToAgent",
  "remote": "https://github.com/ZERO4OREZ/keyToAgent.git",
  "branch": "main"
}
```

Host 执行：

1. 校验 `remote`：必须 `https`、不能内嵌账号密码、host 必须与通道同源（GitHub 通道允许 `github.com`）；
2. 解密通道 key；
3. 生成临时 askpass（`0700`），**key 只放在 git 子进程的环境变量**里；
4. `git -C <repo> push <remote> <branch>`；
5. 删除 askpass；输出经脱敏后返回（失败同样返回尾部几行）；
6. 每次推送都要你批准。

实测输出（会进工具结果，但不含 key）：

```
To https://github.com/ZERO4OREZ/keyToAgent.git
   a2098a6..97010bd  main -> main
```

---

## 9. 威胁模型：防住什么，防不住什么

### 防住的

| 威胁 | 结果 |
|---|---|
| key 进入模型上下文 / 会话日志 / 工具结果 / 页面状态 | 不可能：这些位置从设计上不承载 key |
| 会话导出、分享、fork、上传日志带走 key | 带不走 |
| 平台回显 key（原文/编码/base64/hex/截断边界） | 脱敏并计数 |
| prompt injection 诱导模型"复述/发送 key" | 模型没有 key；请求只能发往通道固定 origin |
| 模型自我提权（新建任意平台、放宽路径、关审批） | 工具层面全部拒绝 |
| 伪造/跨站调用页面写 key 的接口 | owner-only + Host/Origin fence |
| 模型/工具通过接口读页面 | 没有返回 key 的接口 |
| 文件被复制、备份、同步、被别的工具 `grep` | 只有 `k1:` 密文，无包裹密钥解不开 |

### 防不住的（如实说明）

| 威胁 | 原因 |
|---|---|
| **同 UID 的进程**（包括 Agent 自己的 bash） | 能读 Keychain 项（`security` CLI）、能读 fallback 主密钥文件 → 仍可解密。这是"信息流隔离"，不是 OS 级隔离 |
| **DSH 自己管理的模型 key**（`DEEPSEEK_API_KEY` 等） | 仍在同一份 `.credentials.yaml` 里由 DSH provider 明文管理；本插件管不到 |
| 恶意的 Host 侧代码 | 能拿到解密后的 key（信任边界就是 Host 进程） |
| 平台侧的能力边界 | 注意/备注只能"提醒"，最终由平台拒绝（如 403） |

要真正跨过第一条，需要：OS keychain 里**ACL 绑定到签名 App**的存储提供者、独立系统账号、或把 key 放进 Agent 够不到的本机出口代理进程。这是后续方向，本版未做。

---

## 10. 使用

1. 左侧栏 **KeyToAgent** → 选平台/大模型模板 → 填钥匙（和备注）→ 保存；
2. 回对话，直接说 `/key-channel 2 号通道，帮我…`；
3. 写操作会弹一次审批，拒绝即不发送。

页面能力：通道卡片（编号/名字/备注/模型）、编辑、清掉钥匙、删除（二次确认）、测试连接、填入对话框、使用记录（标注 `#1 GitHub`）、自定义平台、需要处理（损坏记录/孤儿钥匙一键清理）。

---

## 11. 代码地图与验证

| 文件 | 内容 |
|---|---|
| `index.js` | Host：策略引擎、请求构造、脱敏、加密、审批、skill provider、页面路由、`git-push` |
| `client.js` | 浏览器半：三步入门、通道卡片、模板卡、编辑/备注/模型、使用记录 |
| `tests/contract.test.mjs` | 正常路径与预置目录（28 项） |
| `tests/adversarial.test.mjs` | 攻击面与回归（78 项：路径/请求头/方法/尺寸/超时/重定向、密钥泄漏通道、权限模型、加密迁移、skill provider 一致性） |
| `tests/client-render.test.mjs` | 浏览器半加载与双语渲染（4 项） |
| `harness/server.mjs` | 本地 harness：真 `client.js` + 真 op 路由 + 假凭证库，用于浏览器里实跑页面 |

```bash
node tests/contract.test.mjs      # 28/28
node tests/adversarial.test.mjs   # 78/78
node tests/client-render.test.mjs # 4/4
node harness/server.mjs           # http://127.0.0.1:4789/harness.html
```

---

## 12. 已知限制

- 审计只在 Host 进程内存里（最近 60 条，重启清空），不是合规级审计；
- 每个通道只支持一种鉴权方式（Bearer / 自定义头 / URL 参数）；AWS SigV4 这类多段签名不做；
- 响应体在大小上限内的内容会进入模型上下文——如果响应本身含敏感数据，那是通道授权范围的问题；
- 「大模型接口」模板默认不逐次审批（否则每问一句都弹窗），成本风险靠服务商侧限额；
- 内部命名空间仍是 `keyrelay/…`、包名仍是 `@local/keyrelay`（历史兼容），对外的产品名/工具名/页面是 KeyToAgent / `keytoagent`。
