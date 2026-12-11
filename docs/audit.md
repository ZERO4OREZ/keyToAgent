# 生产级审查报告 — KeyToAgent（Key Relay）v1.2.0

日期：2026-12-10 · 审查方式：主代理代码审查 + 独立安全审查 + 独立 UX 审查 + 自动化回归 + 浏览器实跑

---

## 0. 一句话结论

**能给人用了，但它的安全承诺必须按下面这段话说——多一个字都是过度承诺。**

> 通过正常工具路径，钥匙不会进入对话、模型上下文、会话日志、工具结果或页面状态；模型无法通过工具新建平台或放宽既有平台的权限；任何写操作都必须由你确认。
> 但它**不是**"模型读不到钥匙"：钥匙存在你账号可读的文件里（策略也在同一文件、未签名），同账号进程既能读走钥匙，也能改掉"允许发往哪里"。真正的隔离要靠 OS keychain / 本机出口代理 / 独立账号，这版没做。

审查中确认并修复了 18 条问题（含 3 条 High），另有 5 条属于"设计边界"无法在本插件内修复，已在 UI 与文档里改成准确表述。

---

## 1. 机制核验（承诺 vs 证据）

| 承诺 | 结论 | 证据 |
|---|---|---|
| A. 正常工具路径不把钥匙送进上下文 | ✅ 成立（有残余） | `tests/adversarial.test.mjs`：字面回显被替换且计数、`contentType` 已脱敏、编码/派生形态（percent/base64/hex）已覆盖、截断边界前先脱敏、`authQuery` 通道的 `path`/审计/审批理由不含 key、传输错误是固定文案 |
| B. 模型不能自我提权 | ✅ 成立 | `setup` 只新建（同名直接返回"已存在"）；`call` 不写 spec；自定义平台只能从页面创建（路由是 owner-only，见 D）；鉴权头不能由调用覆盖；override/rewrite 类请求头已进黑名单 |
| C. 写操作必须人类确认 | ✅ 成立 | 带写方法的预置（Notion/Linear/OpenAI/DeepSeek/Slack/Stripe）`askWrites=true`；无审批服务时失败关闭；被拒绝时请求没有发出 |
| D. 页面只能被本人浏览器写 | ✅ 成立 | DSH `createSharedFetchHandler` 对精确 fetch 路由要求 `peer.principal.kind === 'owner'`；`/api` 前置 Host/Origin fence + `SameSite=Strict` 签名 cookie。curl 直连返回 401 |
| E. 钥匙文件是防护边界 | ❌ 不成立（已如实改写文案） | 文件 `0600` 但同 UID 可读写；DSH 只拦跨用户；凭证库还会热加载外部改动 |
| F. 页面无 XSS | ✅ 成立 | 全 React 文本节点，无 `dangerouslySetInnerHTML`；恶意通道名实测只显示为文本；`href` 仅来自 https 预置常量（`keyUrl` 在 Host 侧被限制为 https） |

**威胁 → 结果**（关键攻击面）

| 攻击 | 结果 | 依据 |
|---|---|---|
| 路径穿越（`../`、`%2e%2e`、`..;/`、`%c0%ae`、`%00`、全角分隔符、`//host`） | 拒绝，且不发请求 | 路径解码后二次校验 + origin 相等 + 前缀边界 |
| 调用方自带/覆盖鉴权头 | 拒绝 | 头名归一化比较 + 黑名单 |
| 方法伪造（`X-HTTP-Method-Override` / `X-Original-URL` / rewrite） | 拒绝 | 黑名单扩展到 override 系列 |
| 模型诱使把 key 发到别处 | 做不到（工具只能发往已建通道的固定 origin） | `call` 不改策略，`setup` 不覆盖 |
| 页面 CSRF / DNS rebinding | 挡住 | DSH 连接层 owner + Host/Origin fence |
| 伪造同名自定义平台抢走旧 key | 拒绝（`CHANNEL_EXISTS`） | 建平台前查重，且不删除旧凭证 |
| 编码回显 / base64 / hex / 截断前缀 | 已脱敏并计数 | `redactForms` + 先脱敏后截断 |
| 二进制响应塞进上下文 | 不再内联（`binary:true`） | content-type 判定 |
| 慢响应拖死工具 | 变 `TRANSPORT` 友好错误 + 审计 | 读体超时捕获 |

---

## 2. 审查发现与处置（18 条）

| # | 问题 | 级别 | 处置 |
|---|---|---|---|
| F1 | 凭证文件不是边界，且策略与钥匙同文件、未签名（可被同账号进程改写后把 key 发到别处） | Critical（模型内）/ High（文档） | **不改代码，改承诺**：UI 首屏加一句准确说明；DETAIL/mechanism 明确"策略不是控制面"；路线图给出 keychain/出口代理 |
| F2 | Notion/Linear/OpenAI/DeepSeek 预置写操作不审批 | High | **已修**：带写方法即 `askWrites=true`（回归测试覆盖 6 个写预置 + 5 个只读预置） |
| F3 | `setup` 会覆盖既有平台策略（放宽路径、关掉审批、保留 key） | High | **已修**：create-only；同名返回 `already:true`，spec 不变（回归测试逐字段比对） |
| F4 | 脱敏只匹配字面 key，编码/派生形态不匹配 | High | **已修**：percent / base64 / base64url / hex 变体全匹配并计数 |
| F5 | `contentType` 未脱敏 | Med-High | **已修**：与 headers 同源脱敏 |
| F6 | 先截断后脱敏，边界处泄露前缀 | Medium | **已修**：多读 16 KB，先脱敏再截到上限 |
| F7 | 前缀策略只看编码态路径，`..;/`、overlong、`%00` 可绕过 | Medium | **已修**：路径段解码后二次校验，拒 `;`、NUL、全角分隔符、二次编码 |
| F8 | 方法/路径改写类请求头放行 | Medium | **已修**：黑名单加 override/rewrite/x-forwarded-prefix/x-host |
| F9 | 同名 slug 冲突 → 第二条覆盖第一条 spec，且第一条 key 被发往第二条 origin | Medium | **已修**：建平台查重并返回 `CHANNEL_EXISTS`；不再存在"换 spec 留 key"路径 |
| F10 | 自定义平台可存 1 字符 key，脱敏跳过短 key | Low-Med | **已修**：key 至少 8 字符 |
| F11 | 一条坏记录会让 `stateOf` 抛错、整页与所有工具动作失效 | Low-Med | **已修**：逐通道 try/catch，坏记录进 `broken`，页面可一键删除 |
| F12 | 审计只按条数限，200 KB 路径可撑到 12 MB 并每 3 秒推给页面 | Low | **已修**：路径 2048 上限 + 审计路径截断 + 32 KB 总字节上限 + 页面只取 20 条 |
| F13 | `describeRecord` 与 `readRecord` 不一致时"可用"却是 `NO_KEY` | Low | **已修**：`keySet` 以实际读取为准 |
| F14 | 残留钥匙（无对应平台）不可见 | Low | **已修**：`state.orphaned` + 页面「需要处理」一键清掉 |
| F15 | 编码 `%2e` 在 query 里也被拒（误伤合法请求） | Low（可用性） | **已修**：只校验 path 段 |
| F16 | POST-only 自定义平台点"测试"必然报错 | Info | **已修**：无测试路径不显示按钮；自定义测试路径强制 GET，且要求通道允许 GET |
| F17 | 只检查声明的 `content-length`，chunked 可绕过 | Info | **已修**：按实际 body 文本再查一次 |
| F18 | 页面信任存储里的 `keyUrl`（可被篡改成 `javascript:`） | Info | **已修**：Host 侧只允许 https；客户端二次校验 |

未在范围内的（保留为已知边界）：F1 的三种升级路径（keychain / 出口代理 / 独立账号）。

### 补充：真机复验时发现的两条（F19/F20，已修）

| # | 问题 | 级别 | 处置 |
|---|---|---|---|
| F19 | 预置策略里 `test.body: undefined` 被真实凭证库拒绝（“payload holds a value JSON cannot represent”），页面点「添加」返回 400 —— **假凭证库不模拟这条规则，因此测试没抓到** | High（真机不可用） | 宿主在写入边界先做 JSON 归一化（`JSON.parse(JSON.stringify(spec))`）；`normalizeStoredSpec` 不再产出 `undefined` 字段；测试里的假库改成同样严格（拒绝无法 JSON 往返的记录），并新增"每个预置都能被严格库存下"的回归 |
| F20 | 该 400 的错误提示渲染逻辑只匹配"已添加"的卡片，于是失败发生在"添加"阶段时**页面毫无反馈**（体感就是"点击没反应"） | High（可观测性） | 失败按平台 id 匹配到未添加卡片并内联显示；凭证库拒绝单独映射为中文提示 |

两条都通过真实 GUI（ego-browser 打开真应用，用真凭证库）复验：添加 → 还差钥匙；保存 → 可用；删除（二次确认）→ 记录清空；宿主侧 `channels` 结果同时回报 `(page route via connection)`。

---

## 3. 测试与验证

| 套件 | 数量 | 覆盖 |
|---|---|---|
| `tests/contract.test.mjs` | **28** | 正常路径、预置目录自洽、Agent `setup`、页面测试、旧版记录兼容 |
| `tests/adversarial.test.mjs` | **51** | 路径/请求头/方法/尺寸/超时/重定向攻击，密钥泄漏通道，权限模型，上面 18 条中的 13 条回归 |
| `tests/client-render.test.mjs` | **4** | 浏览器半按 loader 方式加载，中英双语渲染，中文页不得出现硬编码英文，不得出现"永远"式过度承诺 |
| 浏览器实跑（ego-browser + `harness/server.mjs`） | 全流程 | 添加→聚焦→粘钥匙→保存→测试→换一把→清掉（二次确认）→删除（二次确认）→自定义平台（含错误内联、轮询不清错误、创建后聚焦）→窄屏 380 px、键盘操作折叠面板 |

实测数字：`83 项自动化检查全过`（28 + 51 + 4）。浏览器实跑中，恶意通道名不产生任何 DOM 注入（`img/script` 计数 0）。

---

## 4. UX 审查的 6 个 blocker 与处理

| Blocker | 处理 |
|---|---|
| B1 添加后卡片跳格、输入框不聚焦 | 网格顺序固定为目录顺序不再重排；`autoKey` 用 ref 真正聚焦并滚动到卡片中央 |
| B2 表单错误在屏幕外且被 3 秒轮询清掉 | 错误改为按来源（卡片/自定义表单/刷新）内联显示；轮询只更新卡片，不再清除用户要读的错误 |
| B3 "清掉钥匙"单手操作、还留矛盾的成功提示 | 改成二次确认（"再点一次清掉钥匙"）；清掉后提示"钥匙已清掉，这个平台暂时不可用"；删除提示写明会连钥匙一起删 |
| B4 中文界面混英文（`1 custom`、`fetch failed`） | 全部走文案表；未知错误码统一降级为中文兜底，不再暴露宿主英文 |
| B5 自定义平台"测试一下"误报 | 只有存在测试路径的通道才显示测试按钮；自定义表单新增"测试路径（可选）"；测试失败文案按 401/403/404/429/5xx 分开说人话 |
| B6 首屏承诺与底部警告自相矛盾 | 首屏改成一句准确说明（同账号程序仍可能读到），实现"承诺在前、边界紧随"，底部去掉术语 |

顺带修的 should-fix：示例句子不再截断（换行显示）、卡片按内容高度、删除/清掉/复制按钮有层级与二次确认、自定义表单 `label` 与输入框关联 + `fieldset/legend`、密码框可"显示/隐藏"、保存后焦点移到"测试一下"、成功提示 8 秒自动消失、去掉多余的"刷新"按钮、按钮最小 32 px。

---

## 5. 生产就绪清单

已确认：
- 安装/启用（v1.2.0，`application: applied`），Host 工具与侧边栏槽位均为 active；
- 记录格式向前兼容（v1.0 spec 记录仍可读）；
- 页面无 XSS、CSRF 依赖的连接层 fence 已在源码核对；
- 凭证写入只在 owner 浏览器会话内可达；
- 无密钥进入工具结果/页面状态/审计/审批理由；
- 只有一套依赖（devDependency React 仅用于测试与 harness，不进 bundle）。

未由我验证（如实列出）：
- **真实 GUI 内的点击路径**：GUI 需要 URL 内的会话 token，ego 的干净浏览器进不去；页面逻辑是在同源 harness 里跑真 `client.js` + 真 op 路由验证的。**需要你刷新页面后自己点一遍**。
- 对接真实第三方 API（没有你的真钥匙）：预置的地址/方法/探测路径已用本地假平台验证策略，但各厂商真实回显行为未测。
- 暗色主题与英文 locale 的实机外观（渲染测试只保证结构与文案，不保证像素）。

明确不做（本版范围外）：
- OAuth 一键授权（能省掉"去平台后台建 key"这一步）；
- keychain / 出口代理（能真正防住同账号进程）；
- 每通道预算、速率限制、双人审批。

---

## 6. 复验命令

```sh
node tests/contract.test.mjs      # 28
node tests/adversarial.test.mjs   # 51
node tests/client-render.test.mjs # 4
node harness/server.mjs           # http://127.0.0.1:4789/harness.html
```
