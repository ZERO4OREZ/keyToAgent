/* Key Relay — browser half.
 *
 * The page is deliberately three steps for a newcomer:
 *   ① pick a platform  → ② paste the key once  → ③ go back and just say it.
 *
 * Everything technical (base URL, methods, path prefixes, header names) is
 * already known for the ready-made platforms and lives in the "advanced" fold.
 * The page learns channel names and statuses from the Host route and never
 * receives a key value.
 *
 * Rules learned from the production review that this file keeps:
 *  - a card never moves between cells after it is added, and the key field it
 *    reveals receives focus;
 *  - a poll may refresh cards but may never erase a message the user needs to
 *    read; user-action errors render inside the card or the form they came from;
 *  - destructive actions are two-step, and the second label names what is lost;
 *  - no protocol vocabulary and no raw host error text reach a normal user;
 *  - 测试一下 only appears where a probe actually exists.
 */
window.__ModuleLoader__.load({
  id: '@local/keyrelay',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const { useState, useEffect, useRef, useCallback } = React

    const PLUGIN_ID = 'keyrelay'
    const OP_PATH = 'api/keytoagent/op'
    const CSS_ID = 'keyrelay'

    const TEXT = {
      zh: {
        tab: 'KeyToAgent',
        title: 'KeyToAgent',
        subtitle: '让 Agent 帮你查 GitHub、Notion、高德地图上的事，钥匙只留在这台电脑。',
        safety: '钥匙不会进入对话或日志；但同一账号下的程序（包括 Agent 的终端）仍可能读到它（详见插件说明）。',
        step1: '选平台',
        step2: '粘一次钥匙',
        step3: '回到对话里，直接说',
        platforms: '常用平台',
        morePlatforms: '更多平台（还有 {n} 个）',
        less: '收起',
        add: '添加',
        needsKey: '还差钥匙',
        ready: '可用',
        keyAria: '粘贴 API 钥匙',
        keyPlaceholder: '把钥匙粘在这里（只写进本机）',
        show: '显示',
        hide: '隐藏',
        save: '保存',
        cancel: '取消',
        setKey: '换一把',
        clearKey: '清掉钥匙',
        confirmClear: '再点一次清掉钥匙',
        remove: '删除',
        confirmRemove: '再点一次删除「{name}」',
        test: '测试一下',
        testing: '测试中…',
        testOk: '平台确认这把钥匙可用',
        keySaved: '钥匙已保存，它不会出现在对话里。',
        testFailed: '测试没通过',
        noTest: '这个平台没有自动测试；可以在进阶里填一个测试路径。',
        getKey: '在哪拿这把钥匙？',
        keyFound: '在这创建：',
        copy: '复制这句话',
        copied: '已复制',
        putInComposer: '填入对话框',
        putDone: '已填入对话框，改一下就能发送',
        putCopied: '没找到输入框，已复制到剪贴板（粘贴即可）',
        putFailed: '没能填进去，请手动复制「{text}」',
        sentencePrefix: '用 /key-channel {slot} 号通道',
        sentenceFallback: '帮我做…',
        custom: '进阶：自己填一个平台',
        customHide: '收起自定义平台',
        customCount: '个自定义平台',
        addAnother: '＋ 再加一条通道',
        addFormTitle: '添加「{name}」通道',
        templateTitle: '添加一个大模型接口',
        templateAddr: '服务地址（OpenAI 兼容）',
        templateAddrPlaceholder: 'https://api.example.com（会自动使用 /v1）',
        templateModel: '默认模型',
        templateHeaders: '默认请求头（可选，每行 Name: value）',
        templateSubmit: '添加并保存钥匙',
        keyLabel: '钥匙',
        modelLabel: '默认模型（OpenAI 兼容接口可填）',
        modelPlaceholder: '例如 gpt-4o-mini、deepseek-chat',
        headersLabel: '默认请求头（每行一个 Name: Value，可选）',
        headersPlaceholder: '例如：X-Custom: 1',
        modelShort: '模型',
        noteShort: '备注（这条 key 能做什么，可不填）',
        addSubmit: '添加通道',
        addAnotherTitle: '再加一条「{name}」通道',
        slotHint: '在对话里可以直接说这个号，例如“用 2 号通道”',
        accountAdded: '{name} 已添加，接着粘它的钥匙。',
        nameOptional: '名字（可不填，系统会按编号命名）',
        nameLabel: '名字',
        namePlaceholder: '例如：工作 GitHub',
        purposeLabel: '用途（可选）',
        purposePlaceholder: '例如：工作用、只读',
        createAccount: '创建通道',
        rename: '编辑',
        renameTitle: '编辑这个通道',
        saveName: '保存',
        noteLabel: '备注（这个通道具体能做什么）',
        notePlaceholder: '例如：只能读仓库，不能建仓库；建仓库要 Administration 写权限',
        label: '名称',
        labelPlaceholder: '比如：我的公司系统',
        addr: '平台地址',
        addrPlaceholder: 'https://api.example.com',
        auth: '鉴权方式',
        authBearer: '平台密钥（Authorization: Bearer）',
        authHeader: '自定义请求头（X-Api-Key）',
        authQuery: '网址参数（地图类常见）',
        authNone: '不需要鉴权',
        param: '参数名',
        methods: '允许方法',
        methodsHint: '勾选“提交/修改/删除”等于允许 Agent 写入这个平台，每次都会先问过你。',
        methodGet: '读取 GET',
        methodPost: '提交 POST',
        methodPut: '修改 PUT',
        methodPatch: '修改 PATCH',
        methodDelete: '删除 DELETE',
        paths: '访问范围',
        pathsHint: '留空＝整个平台；不确定就留空。要收窄可填前缀，例如 /v1',
        testPath: '测试路径（可选）',
        testPathHint: '例如 /v1/me；填了才会出现“测试一下”',
        create: '创建',
        needAttention: '需要处理',
        orphanText: '有一条钥匙没有对应的平台（可能平台已被删除）',
        brokenText: '有一个平台记录损坏了，可以删掉重来',
        clearOrphan: '清掉这条钥匙',
        deleteBroken: '删掉这条记录',
        calls: '使用记录',
        noCalls: '还没有使用过。',
        callRead: '读取',
        callWrite: '提交',
        callOk: '成功',
        callFail: '失败',
        redacted: '处已脱敏',
        footnote: '钥匙写进本机凭证库，不进对话、不进日志。和你同一账号的程序仍可能读到它——这是信息流隔离，不是系统级隔离。',
        failed: '没成功',
        refreshFailed: '本地接口暂时不可用，正在重试。',
        refreshDetailMissing: '插件接口没有注册：到 Plugins 页确认 KeyToAgent 已启用，然后重启一次 DSH。',
        refreshDetailAuth: '页面会话已失效：刷新页面即可恢复。',
        refreshDetailNetwork: '连不上本机服务：检查 DSH 是否还在运行。',
        retry: '重试',
        unreadable: '钥匙无法解密',
        unreadableHint: '包裹密钥变了或丢失；请换一把钥匙。',
        noticeClose: '关闭提示',
        errStore: '这台机器的凭证库没装好，先检查插件是否正常',
        errKey: '钥匙不对：太短，或者复制时带了空格',
        errAddress: '平台地址要填完整网址，例如 https://api.example.com（内网可以用 http://）',
        errPath: '这个地址不在平台允许的范围内',
        errMethod: '这个平台不允许这个操作',
        errHeader: '请求头名字不合法',
        errBody: '请求内容不对',
        errTransport: '连不上这个平台，检查一下网络或地址',
        errLocalDown: '连不上本机的 KeyToAgent 服务，稍后会自动重试',
        errSessionExpired: '页面会话失效了，刷新页面即可',
        errEndpointMissing: '插件接口没有注册：到 Plugins 页确认 KeyToAgent 已启用，然后重启一次 DSH',
        errDenied: '这次操作没有被批准',
        errNoChannel: '这个平台还没加进来',
        errExists: '已经有一个同名的平台了，换个名字再试',
        errStoreRejected: '这台机器的凭证库拒绝了这条记录；把插件更新到最新版或重启一次应用再试',
        errUnknown: '操作没有完成，稍后再试一次',
        keyCleared: '钥匙已清掉，这个平台暂时不可用。',
        platformDeleted: '已删除这个平台和它的钥匙。',
        customAdded: '{name} 已添加，接着粘一把钥匙。',
        reason401: '平台拒绝了这把钥匙（钥匙无效或权限不够）',
        reason404: '平台的这个接口不存在，可能地址或路径填错了',
        reason429: '平台太忙，请求被限制了，过几分钟再试',
        reason500: '平台自己出错了（不是你的钥匙问题）',
        reasonNetwork: '网络连不上这个平台',
        reasonOther: '平台返回了 HTTP {n}',
      },
      en: {
        tab: 'KeyToAgent',
        title: 'KeyToAgent',
        subtitle: 'Let the agent look things up on GitHub, Notion, Amap and more — while the key stays on this machine.',
        safety: 'The key never enters the conversation or a log — but a program running as your account (including the agent’s terminal) can still read it (see the plugin notes).',
        step1: 'Pick a platform',
        step2: 'Paste the key once',
        step3: 'Go back and just ask',
        platforms: 'Common platforms',
        morePlatforms: 'More platforms ({n} left)',
        less: 'Show less',
        add: 'Add',
        needsKey: 'Needs a key',
        ready: 'Ready',
        keyAria: 'Paste an API key',
        keyPlaceholder: 'Paste the key here (stored on this machine only)',
        show: 'Show',
        hide: 'Hide',
        save: 'Save',
        cancel: 'Cancel',
        setKey: 'Replace',
        clearKey: 'Clear key',
        confirmClear: 'Click again to clear the key',
        remove: 'Delete',
        confirmRemove: 'Click again to delete “{name}”',
        test: 'Test it',
        testing: 'Testing…',
        testOk: 'The platform accepted this key',
        keySaved: 'Key saved. It never enters the conversation.',
        testFailed: 'Test failed',
        noTest: 'This platform has no automatic test; add a test path under the advanced form.',
        getKey: 'Where do I get the key?',
        keyFound: 'Create one here:',
        copy: 'Copy this sentence',
        copied: 'Copied',
        putInComposer: 'Fill the composer',
        putDone: 'Filled the composer — edit it and send',
        putCopied: 'No composer found; copied to the clipboard instead',
        putFailed: 'Could not fill it; copy “{text}” manually',
        sentencePrefix: 'Use channel #{slot}: ',
        sentenceFallback: 'help me with …',
        custom: 'Advanced: add a platform yourself',
        customHide: 'Hide the custom form',
        customCount: 'custom platform(s)',
        addAnother: '+ Add another channel',
        addFormTitle: 'Add a “{name}” channel',
        templateTitle: 'Add an OpenAI-compatible model endpoint',
        templateAddr: 'Base URL (OpenAI-compatible)',
        templateAddrPlaceholder: 'https://api.example.com (uses /v1 automatically)',
        templateModel: 'Default model',
        templateHeaders: 'Default headers (optional, one Name: value per line)',
        templateSubmit: 'Add and store the key',
        keyLabel: 'Key',
        modelLabel: 'Default model (OpenAI-compatible APIs)',
        modelPlaceholder: 'e.g. gpt-4o-mini, deepseek-chat',
        headersLabel: 'Default headers (one "Name: value" per line, optional)',
        headersPlaceholder: 'e.g. X-Custom: 1',
        modelShort: 'Model',
        noteShort: 'Note — what this key may do (optional)',
        addSubmit: 'Add channel',
        addAnotherTitle: 'Another “{name}” channel',
        slotHint: 'Say this number in the conversation, e.g. “use channel 2”',
        accountAdded: '{name} added; paste its key next.',
        nameOptional: 'Name (optional; the number is used otherwise)',
        nameLabel: 'Name',
        namePlaceholder: 'e.g. Work GitHub',
        purposeLabel: 'What it is for (optional)',
        purposePlaceholder: 'e.g. work use, read-only',
        createAccount: 'Create channel',
        rename: 'Edit',
        renameTitle: 'Edit this channel',
        saveName: 'Save',
        noteLabel: 'Note — what this key may do',
        notePlaceholder: 'e.g. read repositories only; creating one needs Administration write',
        label: 'Name',
        labelPlaceholder: 'e.g. our internal service',
        addr: 'Base URL',
        addrPlaceholder: 'https://api.example.com',
        auth: 'Authentication',
        authBearer: 'Platform key (Authorization: Bearer)',
        authHeader: 'Custom header (X-Api-Key)',
        authQuery: 'URL parameter (maps and similar)',
        authNone: 'No authentication',
        param: 'Parameter name',
        methods: 'Allowed methods',
        methodsHint: 'Ticking submit/change/delete lets the agent write to this platform; it will ask you first every time.',
        methodGet: 'Read GET',
        methodPost: 'Submit POST',
        methodPut: 'Change PUT',
        methodPatch: 'Change PATCH',
        methodDelete: 'Delete DELETE',
        paths: 'Reach',
        pathsHint: 'Empty means the whole platform; leave it empty when unsure. A prefix such as /v1 narrows it.',
        testPath: 'Test path (optional)',
        testPathHint: 'e.g. /v1/me; only with a test path does “Test it” appear',
        create: 'Create',
        needAttention: 'Needs attention',
        orphanText: 'A key has no platform any more (the platform may have been deleted)',
        brokenText: 'A platform record is damaged; delete it and start again',
        clearOrphan: 'Clear this key',
        deleteBroken: 'Delete this record',
        calls: 'Usage',
        noCalls: 'Nothing used yet.',
        callRead: 'read',
        callWrite: 'submit',
        callOk: 'ok',
        callFail: 'failed',
        redacted: 'redacted',
        footnote: 'The key is written to the local credential file, never to the conversation or a log. A program running as your account can still read it — information-flow isolation, not OS-level isolation.',
        failed: 'Failed',
        refreshFailed: 'The local endpoint is unavailable; retrying.',
        refreshDetailMissing: 'The plugin endpoint is not mounted: check that KeyToAgent is enabled in Plugins, then restart DSH once.',
        refreshDetailAuth: 'This page session expired: reload the page.',
        refreshDetailNetwork: 'The local service is not reachable: check that DSH is still running.',
        retry: 'Retry',
        unreadable: 'Key cannot be decrypted',
        unreadableHint: 'The wrapping key changed or went missing; replace the key.',
        noticeClose: 'Dismiss',
        errStore: 'The local credential store is not mounted',
        errKey: 'That key is too short, or the paste carried spaces',
        errAddress: 'The base URL must be complete, e.g. https://api.example.com (http:// is fine on a local network)',
        errPath: 'That address is outside what the platform allows',
        errMethod: 'The platform does not allow that operation',
        errHeader: 'That header name is not valid',
        errBody: 'That request body is not valid',
        errTransport: 'Cannot reach the platform; check the network or the address',
        errLocalDown: 'Cannot reach the local KeyToAgent endpoint; retrying automatically',
        errSessionExpired: 'The page session expired; reload the page',
        errEndpointMissing: 'The plugin endpoint is not mounted: enable KeyToAgent in Plugins, then restart DSH once',
        errDenied: 'This action was not approved',
        errNoChannel: 'That platform is not set up yet',
        errExists: 'A platform with that name already exists; pick another name',
        errStoreRejected: 'The local credential store refused this record; update the plugin or restart the app',
        errUnknown: 'The operation did not complete; try again',
        keyCleared: 'Key cleared; this platform is unusable until a new key is pasted.',
        platformDeleted: 'The platform and its key were deleted.',
        customAdded: '{name} was added; paste its key next.',
        reason401: 'The platform rejected this key (invalid or not permitted)',
        reason404: 'That endpoint does not exist; the address or path may be wrong',
        reason429: 'The platform is rate limiting; try again in a few minutes',
        reason500: 'The platform itself failed (not your key)',
        reasonNetwork: 'Cannot reach the platform',
        reasonOther: 'The platform answered HTTP {n}',
      },
    }

    const CSS = `
.kr-page{height:100%;overflow-y:auto;background:var(--dsw-alias-bg-base);color:var(--dsw-alias-label-primary);font-size:13px;line-height:1.6}
.kr-inner{max-width:900px;margin:0 auto;padding:26px 24px 56px;display:flex;flex-direction:column;gap:18px}
.kr-title{font-size:19px;font-weight:650;letter-spacing:.01em}
.kr-sub{margin-top:5px;color:var(--dsw-alias-label-secondary);font-size:12.5px;max-width:580px}
.kr-steps{display:flex;gap:8px;flex-wrap:wrap;align-items:center;color:var(--dsw-alias-label-secondary);font-size:12px}
.kr-step{display:inline-flex;align-items:center;gap:6px;background:var(--dsw-alias-bg-layer-1);border:1px solid var(--dsw-alias-border-l1);border-radius:999px;padding:5px 11px}
.kr-step b{display:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;border-radius:50%;background:var(--dsw-alias-brand-primary);color:var(--dsw-alias-bg-base);font-size:10.5px;font-weight:600}
.kr-safety{font-size:11.5px;color:var(--dsw-alias-label-secondary);max-width:640px;margin-top:2px}
.kr-sec-head{display:flex;align-items:baseline;justify-content:space-between;gap:8px}
.kr-sec-title{font-weight:600;font-size:13.5px}
.kr-btn{appearance:none;border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-1);color:var(--dsw-alias-label-primary);border-radius:8px;padding:5px 11px;min-height:32px;font:inherit;font-size:12px;cursor:pointer;white-space:nowrap}
.kr-btn:hover:not(:disabled){background:var(--dsw-alias-bg-layer-2)}
.kr-btn:disabled{opacity:.5;cursor:default}
.kr-btn:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:1px}
.kr-btn.primary{background:var(--dsw-alias-brand-primary);border-color:transparent;color:var(--dsw-alias-bg-base)}
.kr-btn.primary:hover:not(:disabled){filter:brightness(1.05)}
.kr-btn.ghost{border-color:transparent;background:transparent;color:var(--dsw-alias-label-primary);opacity:.78;padding:4px 6px;min-height:32px}
.kr-btn.ghost:hover:not(:disabled){opacity:1;background:var(--dsw-alias-bg-layer-2)}
.kr-btn.danger{border-color:transparent;background:transparent;color:var(--dsw-alias-label-primary);opacity:.78;padding:4px 6px;min-height:32px}
.kr-btn.danger:hover:not(:disabled),.kr-btn.danger[data-armed=true]{opacity:1;color:var(--dsw-alias-state-error-primary)}
.kr-btn.danger[data-armed=true]{border-color:var(--dsw-alias-state-error-primary)}
.kr-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(258px,1fr));gap:12px;align-items:start}
.kr-card{border:1px solid var(--dsw-alias-border-l1);border-radius:12px;background:var(--dsw-alias-bg-layer-1);padding:13px 14px;display:flex;flex-direction:column;gap:8px}
.kr-card.active{border-color:var(--dsw-alias-brand-primary)}
.kr-card-top{display:flex;align-items:center;justify-content:space-between;gap:8px}
.kr-head-l{display:flex;align-items:center;gap:8px;min-width:0}
.kr-mark{display:inline-flex;align-items:center;justify-content:center;width:22px;height:22px;flex:0 0 auto;border-radius:6px;background:var(--dsw-alias-bg-layer-2);border:1px solid var(--dsw-alias-border-l1);color:var(--dsw-alias-label-secondary);font-size:11.5px;font-weight:600;line-height:1}
.kr-name{font-weight:600;font-size:14px;overflow-wrap:anywhere}
.kr-slot{display:inline-flex;align-items:center;justify-content:center;min-width:26px;height:20px;padding:0 5px;border-radius:6px;background:var(--dsw-alias-bg-layer-2);border:1px solid var(--dsw-alias-border-l1);color:var(--dsw-alias-label-secondary);font-size:11px;font-weight:600;flex:0 0 auto}
.kr-tag{font-size:12px;color:var(--dsw-alias-label-secondary);line-height:1.5;overflow-wrap:anywhere}
.kr-purpose{font-size:11.5px;color:var(--dsw-alias-label-secondary);opacity:.9;overflow-wrap:anywhere}
.kr-note-channel{font-size:11.5px;color:var(--dsw-alias-label-secondary);border-left:2px solid var(--dsw-alias-border-l2);padding-left:7px;overflow-wrap:anywhere}
.kr-mini{display:grid;grid-template-columns:1fr;gap:6px;border-top:1px solid var(--dsw-alias-border-l1);padding-top:8px;margin-top:2px}
.kr-mini-title{font-size:12px;font-weight:500}
.kr-state{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;color:var(--dsw-alias-label-secondary)}
.kr-dot{width:7px;height:7px;border-radius:50%;background:var(--dsw-alias-state-idle-primary);flex:0 0 auto}
.kr-dot.ok{background:var(--dsw-alias-state-success-primary)}
.kr-dot.wait{background:var(--dsw-alias-state-warn-primary)}
.kr-actions{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:2px}
.kr-input{font:inherit;font-size:12px;color:var(--dsw-alias-label-primary);background:var(--dsw-alias-bg-base);border:1px solid var(--dsw-alias-border-l2);border-radius:8px;padding:6px 9px;min-width:0;width:100%;box-sizing:border-box;min-height:32px}
.kr-input:focus{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:-1px;border-color:transparent}
.kr-input.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.kr-keyrow{display:flex;flex-direction:column;gap:6px}
.kr-keyline{display:flex;gap:6px;align-items:center}
.kr-help{font-size:11px;color:var(--dsw-alias-label-secondary)}
.kr-help a{color:var(--dsw-alias-brand-primary);text-decoration:none}
.kr-help a:hover{text-decoration:underline}
.kr-keyhow{font-size:11.5px;color:var(--dsw-alias-label-secondary);background:var(--dsw-alias-bg-base);border:1px solid var(--dsw-alias-border-l1);border-radius:8px;padding:7px 9px}
.kr-example{font-size:12px;color:var(--dsw-alias-label-secondary);background:var(--dsw-alias-bg-base);border:1px solid var(--dsw-alias-border-l1);border-radius:8px;padding:7px 9px;display:flex;gap:8px;align-items:flex-start;flex-wrap:wrap}
.kr-example span{flex:1 1 160px;min-width:0;overflow-wrap:anywhere}
.kr-note{font-size:12.5px;padding:9px 12px;border-radius:9px;background:var(--dsw-alias-bg-layer-2);border:1px solid var(--dsw-alias-border-l1);color:var(--dsw-alias-label-primary);display:flex;gap:10px;align-items:center}
.kr-note.bad{color:var(--dsw-alias-state-error-primary)}
.kr-note.good{color:var(--dsw-alias-state-success-primary)}
.kr-note.inline{font-size:12px;padding:7px 9px}
.kr-note .grow{flex:1}
.kr-fold{border:1px solid var(--dsw-alias-border-l1);border-radius:12px;background:var(--dsw-alias-bg-layer-1)}
.kr-fold-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:11px 14px;cursor:pointer;user-select:none;width:100%;box-sizing:border-box;border:0;border-radius:12px;background:transparent;font:inherit;color:inherit;text-align:left}
.kr-fold-head:hover{background:var(--dsw-alias-bg-layer-2)}
.kr-fold-head:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:-2px}
.kr-fold-body{padding:0 14px 14px;display:flex;flex-direction:column;gap:10px}
.kr-form{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px}
.kr-field{display:flex;flex-direction:column;gap:4px;min-width:0}
.kr-field.wide{grid-column:1 / -1}
.kr-lbl{font-size:12px;font-weight:500}
.kr-check{display:flex;gap:12px;flex-wrap:wrap}
.kr-check label{display:inline-flex;align-items:center;gap:5px;font-size:12px;cursor:pointer;min-height:24px}
.kr-calls{display:flex;flex-direction:column;gap:5px;font-size:11.5px}
.kr-call{display:flex;gap:9px;align-items:baseline;color:var(--dsw-alias-label-secondary);flex-wrap:wrap}
.kr-call .st{color:var(--dsw-alias-state-success-primary)}
.kr-call .st.bad{color:var(--dsw-alias-state-error-primary)}
.kr-foot{font-size:11.5px;color:var(--dsw-alias-label-secondary);border-top:1px solid var(--dsw-alias-border-l1);padding-top:12px}
`

    function KeyrelayIcon({ size = 18, active }) {
      const edge = typeof size === 'number' && size > 0 ? size : 18
      return h(
        'svg',
        { width: edge, height: edge, viewBox: '0 0 64 64', 'aria-hidden': true, xmlns: 'http://www.w3.org/2000/svg', style: { opacity: active ? 1 : 0.82 } },
        h('path', { d: 'M32 6 54 15v16c0 12-9 20-22 27C19 51 10 43 10 31V15Z', fill: 'var(--dsw-alias-label-primary)', opacity: 0.92 }),
        h('path', { d: 'M32 13 47 19.4V31c0 9-6.6 15.4-15 20.6C23.6 46.4 17 40 17 31V19.4Z', fill: 'var(--dsw-alias-bg-layer-1)' }),
        h('circle', { cx: 32, cy: 28, r: 5.4, fill: 'var(--dsw-alias-brand-primary)' }),
        h('path', { d: 'M29.6 45.5h4.8l-.8-12h-3.2Z', fill: 'var(--dsw-alias-brand-primary)' }),
        h('circle', { cx: 49, cy: 47, r: 4.6, fill: 'var(--dsw-alias-brand-primary)' }),
        h('circle', { cx: 15, cy: 47, r: 4.6, fill: 'var(--dsw-alias-brand-primary)' }),
        h('path', { d: 'M19.6 47h5.4M39 47h5.4', stroke: 'var(--dsw-alias-label-secondary)', strokeWidth: 2, strokeLinecap: 'round', opacity: 0.75 }),
      )
    }

    const LEGACY_OP_PATH = 'api/keyrelay/op'
    let knownOpPath = OP_PATH

    async function callOp(path, payload) {
      const response = await fetch(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const data = await response.json().catch(() => null)
      return { response, data }
    }

    /** Both routes exist so a cached page bundle still reaches the Host. */
    async function op(payload) {
      const paths = knownOpPath === OP_PATH ? [OP_PATH, LEGACY_OP_PATH] : [knownOpPath, OP_PATH]
      let missing = true
      for (const path of paths) {
        let result
        try {
          result = await callOp(path, payload)
        } catch (failure) {
          continue
        }
        const { response, data } = result
        if (data === null) {
          if (response.status === 404 || response.status === 405) continue
          missing = false
          throw Object.assign(new Error(`HTTP ${response.status}`), { code: response.status === 401 || response.status === 403 ? 'AUTH' : 'ROUTE' })
        }
        knownOpPath = path
        missing = false
        if (data.ok !== true) {
          const error = new Error(data.error?.message || 'operation failed')
          error.code = data.error?.code
          throw error
        }
        return data.value
      }
      throw Object.assign(new Error('the plugin endpoint is missing'), { code: missing ? 'MISSING' : 'ROUTE' })
    }

    const pick = (value, locale) => (value && typeof value === 'object' ? value[locale] || value.en || value.zh || '' : String(value ?? ''))
    const fill = (template, values) => template.replace(/\{([a-z]+)\}/gi, (_, name) => String(values[name] ?? ''))

    function explain(error, T) {
      if (!error) return T.errUnknown
      const code = error.code || ''
      if (code === 'NO_STORE') return T.errStore
      if (code === 'BAD_KEY') return T.errKey
      if (code === 'NO_KEY') return T.unreadableHint
      if (code === 'BAD_BASE_URL' || code === 'BAD_CHANNEL_ID') return T.errAddress
      if (code === 'BAD_PATH' || code === 'PATH_NOT_ALLOWED') return T.errPath
      if (code === 'BAD_METHOD' || code === 'METHOD_NOT_ALLOWED' || code === 'NO_PROBE') return T.errMethod
      if (code === 'BAD_HEADERS') return T.errHeader
      if (code === 'BAD_INPUT' || code === 'BAD_BODY' || code === 'BAD_OP') return T.errBody
      if (code === 'TRANSPORT') return T.errTransport
      if (code === 'MISSING') return T.errEndpointMissing
      if (code === 'AUTH') return T.errSessionExpired
      if (code === 'ROUTE') return T.errLocalDown
      if (code === 'NOT_APPROVED' || code === 'NO_APPROVAL') return T.errDenied
      if (code === 'NO_CHANNEL') return T.errNoChannel
      if (code === 'CHANNEL_EXISTS') return T.errExists
      if (code === 'STORE_REJECTED') return T.errStoreRejected
      return T.errUnknown
    }

    function refreshDetail(error, T) {
      const code = error?.code || ''
      if (code === 'MISSING') return T.refreshDetailMissing
      if (code === 'AUTH') return T.refreshDetailAuth
      if (code === 'ROUTE') return T.refreshDetailNetwork
      return ''
    }

    function testReason(status, T) {
      if (status === 401 || status === 403) return T.reason401
      if (status === 404) return T.reason404
      if (status === 429) return T.reason429
      if (status >= 500) return T.reason500
      if (status === 0) return T.reasonNetwork
      return fill(T.reasonOther, { n: status })
    }

    function useAutoDismiss(value, clear, delayMs) {
      useEffect(() => {
        if (!value) return undefined
        const timer = setTimeout(clear, delayMs)
        return () => clearTimeout(timer)
      }, [value, clear, delayMs])
    }

    /* ------------------------------------------------------------------ *
     * One platform card
     * ------------------------------------------------------------------ */

    function PlatformCard({ preset, channel, T, locale, busy, autoKey, error, standalone, onAdd, onSetKey, onClearKey, onDelete, onTest, onDismissError, onRename, onAddAnother, onUse }) {
      const [value, setValue] = useState('')
      const [reveal, setReveal] = useState(false)
      const [editing, setEditing] = useState(false)
      const [testing, setTesting] = useState(false)
      const [testResult, setTestResult] = useState(null)
      const [armed, setArmed] = useState('')
      const [useStatus, setUseStatus] = useState('')
      const [showHow, setShowHow] = useState(false)
      const [renaming, setRenaming] = useState(false)
      const [renameName, setRenameName] = useState('')
      const [renamePurpose, setRenamePurpose] = useState('')
      const [renameNote, setRenameNote] = useState('')
      const [renameModel, setRenameModel] = useState('')
      const [renameHeaders, setRenameHeaders] = useState('')
      const [addingAnother, setAddingAnother] = useState(false)
      const [addKey, setAddKey] = useState('')
      const [addNote, setAddNote] = useState('')
      const [addAddr, setAddAddr] = useState('')
      const [addModel, setAddModel] = useState('')
      const [addHeaders, setAddHeaders] = useState('')
      const isTemplate = preset.template === true
      const [newName, setNewName] = useState('')
      const [newPurpose, setNewPurpose] = useState('')
      const [newNote, setNewNote] = useState('')
      const inputRef = useRef(null)
      const actionRef = useRef(null)
      const [justSaved, setJustSaved] = useState(false)
      const ready = channel?.keySet === true
      const unreadable = channel?.keyState === 'unreadable'
      const added = channel !== undefined
      const testable = channel?.testable === true
      const name = channel?.name ?? preset.name

      useEffect(() => {
        setArmed('')
        setTestResult(null)
        setEditing(false)
      }, [channel?.id, ready])

      useEffect(() => {
        if (!added || ready || !autoKey) return
        const focus = () => {
          const element = inputRef.current
          if (element === null) return
          element.scrollIntoView({ block: 'center' })
          element.focus()
        }
        const timer = setTimeout(focus, 0)
        return () => clearTimeout(timer)
      }, [added, ready, autoKey])

      useEffect(() => {
        if (!armed) return undefined
        const timer = setTimeout(() => setArmed(''), 4000)
        return () => clearTimeout(timer)
      }, [armed])

      useEffect(() => {
        if (!justSaved || !ready) return undefined
        const timer = setTimeout(() => {
          actionRef.current?.focus()
          setJustSaved(false)
        }, 0)
        return () => clearTimeout(timer)
      }, [justSaved, ready])

      useEffect(() => {
        if (!useStatus) return undefined
        const timer = setTimeout(() => setUseStatus(''), 4000)
        return () => clearTimeout(timer)
      }, [useStatus])

      const save = useCallback(async () => {
        if (value.trim() === '') return
        const ok = await onSetKey(channel.id, value.trim())
        if (ok) {
          setValue('')
          setReveal(false)
          setEditing(false)
          setJustSaved(true)
        }
      }, [value, channel?.id, onSetKey])

      const runTest = useCallback(async () => {
        setTesting(true)
        try {
          setTestResult(await onTest(channel.id))
        } catch (failure) {
          setTestResult({ ok: false, status: 0, reason: explain(failure, T) })
        } finally {
          setTesting(false)
        }
      }, [channel?.id, onTest, T])

      const remove = useCallback(() => {
        if (armed !== 'delete') {
          setArmed('delete')
          return
        }
        setArmed('')
        onDelete(channel.id)
      }, [armed, onDelete, channel?.id])

      const clear = useCallback(() => {
        if (armed !== 'clear') {
          setArmed('clear')
          return
        }
        setArmed('')
        onClearKey(channel.id)
      }, [armed, onClearKey, channel?.id])

      const cancelEdit = useCallback(() => {
        setEditing(false)
        setReveal(false)
      }, [])

      const example = pick(channel?.example ?? preset.example, locale)
      const slotNumber = channel?.slot ?? 0
      const composed = slotNumber > 0 ? fill(T.sentencePrefix, { slot: slotNumber }) : example
      const keyHow = pick(channel?.keyHow ?? preset.keyHow, locale)
      const keyUrl = /^https:\/\//.test(channel?.keyUrl || preset.keyUrl || '') ? channel?.keyUrl || preset.keyUrl : ''
      const cardError = error && error.scope === 'card' && error.id === (channel?.id ?? preset.id)

      return h(
        'div',
        { className: `kr-card${editing ? ' active' : ''}` },
        h(
          'div',
          { className: 'kr-card-top' },
          h(
            'span',
            { className: 'kr-head-l' },
            h('span', { className: 'kr-mark', 'aria-hidden': true }, name.trim().slice(0, 1)),
            h('span', { className: 'kr-name' }, name),
            added && channel.slot > 0 ? h('span', { className: 'kr-slot', title: T.slotHint }, `#${channel.slot}`) : null,
          ),
          added
            ? h(
                'span',
                { className: 'kr-state' },
                h('span', { className: `kr-dot${ready ? ' ok' : ' wait'}` }),
                ready ? T.ready : unreadable ? T.unreadable : T.needsKey,
              )
            : null,
        ),
        h('div', { className: 'kr-tag' }, pick(channel?.tagline ?? preset.tagline, locale)),
        channel?.purpose ? h('div', { className: 'kr-purpose' }, channel.purpose) : null,
        channel?.note ? h('div', { className: 'kr-note-channel' }, channel.note) : null,
        channel?.model ? h('div', { className: 'kr-purpose' }, `${T.modelShort}: ${channel.model}`) : null,

        // not added yet: the form asks for the key and the note together
        !added && !addingAnother
          ? h(
              'div',
              null,
              h('div', { className: 'kr-actions' }, h('button', { className: 'kr-btn primary', type: 'button', disabled: busy, onClick: () => setAddingAnother(true) }, T.add)),
              unreadable ? h('div', { className: 'kr-help' }, T.unreadableHint) : null,
              cardError
                ? h(
                    'div',
                    { className: 'kr-note bad inline', role: 'alert' },
                    h('span', { className: 'grow' }, explain(error.failure, T)),
                    h('button', { className: 'kr-btn ghost', type: 'button', 'aria-label': T.noticeClose, onClick: onDismissError }, '×'),
                  )
                : null,
            )
          : null,

        // waiting for a key, or replacing one
        added && (!ready || editing)
          ? h(
              'div',
              { className: 'kr-keyrow' },
              unreadable ? h('div', { className: 'kr-help' }, T.unreadableHint) : null,
              cardError
                ? h(
                    'div',
                    { className: 'kr-note bad inline', role: 'alert' },
                    h('span', { className: 'grow' }, explain(error.failure, T)),
                    h('button', { className: 'kr-btn ghost', type: 'button', 'aria-label': T.noticeClose, onClick: onDismissError }, '×'),
                  )
                : null,
              h(
                'div',
                { className: 'kr-keyline' },
                h('input', {
                  className: 'kr-input mono',
                  ref: inputRef,
                  type: reveal ? 'text' : 'password',
                  value,
                  spellCheck: false,
                  autoComplete: 'off',
                  placeholder: T.keyPlaceholder,
                  'aria-label': T.keyAria,
                  onChange: (event) => setValue(event.target.value),
                  onKeyDown: (event) => {
                    if (event.key === 'Enter') save()
                    if (event.key === 'Escape') cancelEdit()
                  },
                }),
                h(
                  'button',
                  { className: 'kr-btn ghost', type: 'button', onClick: () => setReveal((open) => !open), 'aria-pressed': reveal },
                  reveal ? T.hide : T.show,
                ),
              ),
              h(
                'div',
                { className: 'kr-actions' },
                h('button', { className: 'kr-btn primary', type: 'button', disabled: busy || value.trim() === '', onClick: save }, T.save),
                editing && ready ? h('button', { className: 'kr-btn ghost', type: 'button', onClick: cancelEdit }, T.cancel) : null,
                h(
                  'button',
                  { className: 'kr-btn ghost', type: 'button', disabled: busy, onClick: () => { setRenameName(channel.name); setRenamePurpose(channel.purpose || ''); setRenaming(true) } },
                  T.rename,
                ),
                !standalone
                  ? h('button', { className: 'kr-btn ghost', type: 'button', disabled: busy, onClick: () => { setAddingAnother(true); setAddKey(''); setAddNote('') } }, T.addAnother)
                  : null,
                h(
                  'button',
                  { className: 'kr-btn danger', type: 'button', disabled: busy, 'data-armed': armed === 'delete', onClick: remove },
                  armed === 'delete' ? fill(T.confirmRemove, { name }) : T.remove,
                ),
              ),
              keyUrl
                ? h(
                    'div',
                    { className: 'kr-help' },
                    h('a', { href: keyUrl, target: '_blank', rel: 'noreferrer' }, `${T.keyFound} ${keyUrl.replace(/^https:\/\//, '')}`),
                  )
                : null,
              keyHow
                ? h(
                    'div',
                    null,
                    h(
                      'button',
                      {
                        className: 'kr-btn ghost',
                        type: 'button',
                        'aria-expanded': showHow,
                        onClick: () => setShowHow((open) => !open),
                      },
                      T.getKey,
                    ),
                    showHow ? h('div', { className: 'kr-keyhow' }, keyHow) : null,
                  )
                : null,
            )
          : null,

        // rename in place
        added && renaming
          ? h(
              'div',
              { className: 'kr-mini' },
              h('div', { className: 'kr-mini-title' }, T.renameTitle),
              h('input', { className: 'kr-input', value: renameName, placeholder: T.namePlaceholder, onChange: (e) => setRenameName(e.target.value) }),
              h('input', { className: 'kr-input', value: renamePurpose, placeholder: T.purposePlaceholder, onChange: (e) => setRenamePurpose(e.target.value) }),
              h('div', { className: 'kr-help' }, T.noteLabel),
              h('input', { className: 'kr-input', value: renameNote, placeholder: T.notePlaceholder, onChange: (e) => setRenameNote(e.target.value) }),
              h('div', { className: 'kr-help' }, T.modelLabel),
              h('input', { className: 'kr-input mono', value: renameModel, placeholder: T.modelPlaceholder, spellCheck: false, onChange: (e) => setRenameModel(e.target.value) }),
              channel.preset === '' || preset.template === true
                ? h(
                    React.Fragment,
                    null,
                    h('div', { className: 'kr-help' }, T.headersLabel),
                    h('textarea', {
                      className: 'kr-input mono',
                      rows: 3,
                      value: renameHeaders,
                      placeholder: T.headersPlaceholder,
                      onChange: (e) => setRenameHeaders(e.target.value),
                    }),
                  )
                : null,
              h(
                'div',
                { className: 'kr-actions' },
                h(
                  'button',
                  {
                    className: 'kr-btn primary',
                    type: 'button',
                    disabled: busy || renameName.trim() === '',
                    onClick: async () => {
                      const ok = await onRename(channel.id, renameName.trim(), renamePurpose.trim(), renameNote.trim(), renameModel.trim(), renameHeaders)
                      if (ok) setRenaming(false)
                    },
                  },
                  T.saveName,
                ),
                h('button', { className: 'kr-btn ghost', type: 'button', onClick: () => setRenaming(false) }, T.cancel),
              ),
            )
          : null,

        // one form for every "add a channel" flow
        addingAnother
          ? h(
              'div',
              { className: 'kr-mini' },
              h('div', { className: 'kr-mini-title' }, isTemplate ? T.templateTitle : fill(T.addFormTitle, { name: preset.name })),
              isTemplate
                ? h('input', {
                    className: 'kr-input mono',
                    value: addAddr,
                    placeholder: T.templateAddrPlaceholder,
                    spellCheck: false,
                    onChange: (e) => setAddAddr(e.target.value),
                  })
                : null,
              h('input', {
                className: 'kr-input mono',
                type: 'password',
                value: addKey,
                placeholder: T.keyPlaceholder,
                'aria-label': T.keyAria,
                spellCheck: false,
                onChange: (e) => setAddKey(e.target.value),
              }),
              isTemplate
                ? h('input', {
                    className: 'kr-input mono',
                    value: addModel,
                    placeholder: T.modelPlaceholder,
                    spellCheck: false,
                    onChange: (e) => setAddModel(e.target.value),
                  })
                : h('input', { className: 'kr-input', value: addNote, placeholder: T.noteShort, onChange: (e) => setAddNote(e.target.value) }),
              isTemplate
                ? h('textarea', {
                    className: 'kr-input mono',
                    rows: 2,
                    value: addHeaders,
                    placeholder: T.headersPlaceholder,
                    onChange: (e) => setAddHeaders(e.target.value),
                  })
                : null,
              h(
                'div',
                { className: 'kr-actions' },
                h(
                  'button',
                  {
                    className: 'kr-btn primary',
                    type: 'button',
                    disabled: busy || addKey.trim() === '' || (isTemplate && addAddr.trim() === ''),
                    onClick: async () => {
                      const ok = isTemplate
                        ? await onAdd(preset.id, addKey.trim(), '', {
                            baseUrl: addAddr.trim(),
                            model: addModel.trim(),
                            defaultHeaders: addHeaders,
                          })
                        : await onAdd(preset.id, addKey.trim(), addNote.trim())
                      if (ok) {
                        setAddingAnother(false)
                        setAddKey('')
                        setAddNote('')
                        setAddAddr('')
                        setAddModel('')
                        setAddHeaders('')
                      }
                    },
                  },
                  isTemplate ? T.templateSubmit : T.addSubmit,
                ),
                h('button', { className: 'kr-btn ghost', type: 'button', onClick: () => { setAddingAnother(false); setAddKey(''); setAddNote(''); setAddAddr(''); setAddModel(''); setAddHeaders('') } }, T.cancel),
              ),
            )
          : null,

        // ready to use
        added && ready && !editing && !renaming && !addingAnother
          ? h(
              React.Fragment,
              null,
              h(
                'div',
                { className: 'kr-actions' },
                testable
                  ? h(
                      'button',
                      { className: 'kr-btn', type: 'button', ref: actionRef, disabled: busy || testing, onClick: runTest },
                      testing ? T.testing : T.test,
                    )
                  : h('span', { className: 'kr-help' }, T.noTest),
                h(
                  'button',
                  { className: 'kr-btn ghost', type: 'button', ref: testable ? undefined : actionRef, disabled: busy, onClick: () => setEditing(true) },
                  T.setKey,
                ),
                h(
                  'button',
                  { className: 'kr-btn ghost', type: 'button', disabled: busy, 'data-armed': armed === 'clear', onClick: clear },
                  armed === 'clear' ? T.confirmClear : T.clearKey,
                ),
                h(
                  'button',
                  { className: 'kr-btn ghost', type: 'button', disabled: busy, onClick: () => { setRenameName(channel.name); setRenamePurpose(channel.purpose || ''); setRenaming(true) } },
                  T.rename,
                ),
                !standalone
                  ? h('button', { className: 'kr-btn ghost', type: 'button', disabled: busy, onClick: () => { setAddingAnother(true); setAddKey(''); setAddNote('') } }, T.addAnother)
                  : null,
                h(
                  'button',
                  { className: 'kr-btn danger', type: 'button', disabled: busy, 'data-armed': armed === 'delete', onClick: remove },
                  armed === 'delete' ? fill(T.confirmRemove, { name }) : T.remove,
                ),
              ),
              testResult
                ? h(
                    'div',
                    { className: `kr-note inline${testResult.ok ? ' good' : ' bad'}`, role: testResult.ok ? 'status' : 'alert' },
                    h(
                      'span',
                      { className: 'grow' },
                      testResult.ok ? `✓ ${T.testOk}` : `${T.testFailed}：${testResult.reason || testReason(testResult.status, T)}`,
                    ),
                  )
                : null,
              example
                ? h(
                    React.Fragment,
                    null,
                    h(
                      'div',
                      { className: 'kr-example' },
                      h('span', null, `「${composed}」`),
                      h(
                        'button',
                        {
                          className: 'kr-btn',
                          type: 'button',
                          disabled: !onUse,
                          onClick: async () => {
                            if (!onUse) return
                            const sentence = composed
                            const status = await onUse(sentence)
                            setUseStatus(status === 'filled' ? T.putDone : status === 'copied' ? T.putCopied : fill(T.putFailed, { text: sentence }))
                          },
                        },
                        T.putInComposer,
                      ),
                    ),
                    useStatus ? h('div', { className: 'kr-note inline', role: 'status' }, useStatus) : null,
                  )
                : null,
            )
          : null,
      )
    }

    /* ------------------------------------------------------------------ *
     * Advanced custom form
     * ------------------------------------------------------------------ */

    const AUTH_OPTIONS = [
      { value: 'bearer', key: 'authBearer' },
      { value: 'x-api-key', key: 'authHeader' },
      { value: 'query', key: 'authQuery' },
      { value: 'none', key: 'authNone' },
    ]
    const METHOD_OPTIONS = [
      { value: 'GET', key: 'methodGet' },
      { value: 'POST', key: 'methodPost' },
      { value: 'PUT', key: 'methodPut' },
      { value: 'PATCH', key: 'methodPatch' },
      { value: 'DELETE', key: 'methodDelete' },
    ]

    function CustomForm({ T, busy, error, onCreate, onDismissError, onClose }) {
      const [name, setName] = useState('')
      const [addr, setAddr] = useState('')
      const [auth, setAuth] = useState('bearer')
      const [param, setParam] = useState('key')
      const [methods, setMethods] = useState(['GET'])
      const [paths, setPaths] = useState('')
      const [testPath, setTestPath] = useState('')
      const [key, setKey] = useState('')
      const [model, setModel] = useState('')
      const [headers, setHeaders] = useState('')
      const toggle = (method) => setMethods((current) => (current.includes(method) ? current.filter((entry) => entry !== method) : [...current, method]))
      const formError = error && error.scope === 'custom'
      const submit = useCallback(async () => {
        const channel = {
          label: name.trim(),
          baseUrl: addr.trim(),
          auth,
          authName: auth === 'query' ? param.trim() : '',
          methods,
          paths: paths
            .split(',')
            .map((entry) => entry.trim())
            .filter(Boolean),
          testPath: testPath.trim(),
          model: model.trim(),
          defaultHeaders: headers,
        }
        const ok = await onCreate(channel, key.trim())
        if (ok) {
          setName('')
          setAddr('')
          setPaths('')
          setTestPath('')
          setKey('')
          setModel('')
          setHeaders('')
          setMethods(['GET'])
          setAuth('bearer')
          onClose()
        }
      }, [name, addr, auth, param, methods, paths, testPath, key, model, headers, onCreate, onClose])

      return h(
        'div',
        { className: 'kr-fold-body' },
        formError
          ? h(
              'div',
              { className: 'kr-note bad inline', role: 'alert' },
              h('span', { className: 'grow' }, explain(error.failure, T)),
              h('button', { className: 'kr-btn ghost', type: 'button', 'aria-label': T.noticeClose, onClick: onDismissError }, '×'),
            )
          : null,
        h(
          'div',
          { className: 'kr-form' },
          h(
            'div',
            { className: 'kr-field' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-name' }, T.label),
            h('input', { id: 'kr-custom-name', className: 'kr-input', value: name, placeholder: T.labelPlaceholder, onChange: (e) => setName(e.target.value) }),
          ),
          h(
            'div',
            { className: 'kr-field' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-addr' }, T.addr),
            h('input', { id: 'kr-custom-addr', className: 'kr-input mono', value: addr, placeholder: T.addrPlaceholder, spellCheck: false, onChange: (e) => setAddr(e.target.value) }),
          ),
          h(
            'div',
            { className: 'kr-field wide' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-key' }, T.keyLabel),
            h('input', {
              id: 'kr-custom-key',
              className: 'kr-input mono',
              type: 'password',
              value: key,
              placeholder: T.keyPlaceholder,
              spellCheck: false,
              onChange: (e) => setKey(e.target.value),
            }),
          ),
          h(
            'div',
            { className: 'kr-field' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-model' }, T.modelLabel),
            h('input', { id: 'kr-custom-model', className: 'kr-input mono', value: model, placeholder: T.modelPlaceholder, spellCheck: false, onChange: (e) => setModel(e.target.value) }),
          ),
          h(
            'div',
            { className: 'kr-field' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-headers' }, T.headersLabel),
            h('textarea', {
              id: 'kr-custom-headers',
              className: 'kr-input mono',
              rows: 2,
              value: headers,
              placeholder: T.headersPlaceholder,
              onChange: (e) => setHeaders(e.target.value),
            }),
          ),
          h(
            'div',
            { className: 'kr-field' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-auth' }, T.auth),
            h(
              'select',
              { id: 'kr-custom-auth', className: 'kr-input', value: auth, onChange: (e) => setAuth(e.target.value) },
              ...AUTH_OPTIONS.map((option) => h('option', { key: option.value, value: option.value }, T[option.key])),
            ),
          ),
          auth === 'query'
            ? h(
                'div',
                { className: 'kr-field' },
                h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-param' }, T.param),
                h('input', { id: 'kr-custom-param', className: 'kr-input mono', value: param, spellCheck: false, onChange: (e) => setParam(e.target.value) }),
              )
            : null,
          h(
            'fieldset',
            { className: 'kr-field', style: { border: 0, padding: 0, margin: 0 } },
            h('legend', { className: 'kr-lbl', style: { padding: 0 } }, T.methods),
            h(
              'div',
              { className: 'kr-check' },
              ...METHOD_OPTIONS.map((option) =>
                h(
                  'label',
                  { key: option.value },
                  h('input', { type: 'checkbox', checked: methods.includes(option.value), onChange: () => toggle(option.value) }),
                  T[option.key],
                ),
              ),
            ),
            h('span', { className: 'kr-help' }, T.methodsHint),
          ),
          h(
            'div',
            { className: 'kr-field' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-paths' }, T.paths),
            h('input', { id: 'kr-custom-paths', className: 'kr-input mono', value: paths, placeholder: '/v1', spellCheck: false, onChange: (e) => setPaths(e.target.value) }),
            h('span', { className: 'kr-help' }, T.pathsHint),
          ),
          h(
            'div',
            { className: 'kr-field' },
            h('label', { className: 'kr-lbl', htmlFor: 'kr-custom-test' }, T.testPath),
            h('input', { id: 'kr-custom-test', className: 'kr-input mono', value: testPath, placeholder: '/v1/me', spellCheck: false, onChange: (e) => setTestPath(e.target.value) }),
            h('span', { className: 'kr-help' }, T.testPathHint),
          ),
        ),
        h(
          'div',
          { className: 'kr-actions' },
          h(
            'button',
            {
              className: 'kr-btn primary',
              type: 'button',
              disabled: busy || name.trim() === '' || addr.trim() === '' || key.trim() === '' || methods.length === 0,
              onClick: submit,
            },
            T.create,
          ),
          h('button', { className: 'kr-btn ghost', type: 'button', onClick: onClose }, T.cancel),
        ),
      )
    }

    function Orphans({ state, T, busy, run }) {
      const orphaned = state?.orphaned ?? []
      const broken = state?.broken ?? []
      if (orphaned.length === 0 && broken.length === 0) return null
      return h(
        'div',
        { className: 'kr-fold' },
        h('div', { className: 'kr-fold-head', style: { cursor: 'default' } }, h('span', { className: 'kr-sec-title' }, T.needAttention)),
        h(
          'div',
          { className: 'kr-fold-body' },
          ...orphaned.map((id) =>
            h(
              'div',
              { className: 'kr-note inline', key: `orphan-${id}` },
              h('span', { className: 'grow' }, `${T.orphanText}（${id}）`),
              h('button', { className: 'kr-btn ghost', type: 'button', disabled: busy, onClick: () => run({ op: 'clearKey', channel: id }) }, T.clearOrphan),
            ),
          ),
          ...broken.map((entry) =>
            h(
              'div',
              { className: 'kr-note inline', key: `broken-${entry.id}` },
              h('span', { className: 'grow' }, `${T.brokenText}（${entry.id}）`),
              h('button', { className: 'kr-btn ghost', type: 'button', disabled: busy, onClick: () => run({ op: 'deleteChannel', channel: entry.id }) }, T.deleteBroken),
            ),
          ),
        ),
      )
    }

    function Calls({ calls, T }) {
      if (calls.length === 0) return h('div', { className: 'kr-fold-body kr-help' }, T.noCalls)
      return h(
        'div',
        { className: 'kr-fold-body' },
        h(
          'div',
          { className: 'kr-calls' },
          ...calls.map((call, index) =>
            h(
              'div',
              { className: 'kr-call', key: `${call.at}-${index}` },
              h('span', null, new Date(call.at).toLocaleTimeString()),
              h('span', null, call.slot ? `#${call.slot} ${call.name ?? ''}`.trim() : String(call.channel)),
              h(
                'span',
                null,
                `${call.method === 'GET' || call.method === 'HEAD' ? T.callRead : T.callWrite} ${call.path}`,
              ),
              h('span', { className: `st${call.ok ? '' : ' bad'}` }, call.ok ? T.callOk : T.callFail),
              call.redactions > 0 ? h('span', null, `${call.redactions} ${T.redacted}`) : null,
            ),
          ),
        ),
      )
    }

    /* ------------------------------------------------------------------ *
     * The page
     * ------------------------------------------------------------------ */

    function KeyrelayPage({ locale, insert }) {
      const T = TEXT[locale] ?? TEXT.zh
      const [state, setState] = useState(null)
      const [notice, setNotice] = useState(null)
      const [error, setError] = useState(null)
      const [busy, setBusy] = useState(false)
      const [autoKey, setAutoKey] = useState('')
      const [customOpen, setCustomOpen] = useState(false)
      const [callsOpen, setCallsOpen] = useState(false)
      const [allPlatforms, setAllPlatforms] = useState(false)
      const alive = useRef(true)
      const channelsRef = useRef([])
      useEffect(() => {
        alive.current = true
        return () => {
          alive.current = false
        }
      }, [])

      useAutoDismiss(notice, useCallback(() => setNotice(null), []), 8000)

      const refresh = useCallback(async () => {
        try {
          const next = await op({ op: 'state' })
          if (alive.current) {
            setState(next)
            setError((current) => (current && current.scope === 'refresh' ? null : current))
          }
          return true
        } catch (failure) {
          if (alive.current) setError({ scope: 'refresh', failure })
          return false
        }
      }, [])

      useEffect(() => {
        let disposed = false
        let timer
        const schedule = (delay) => {
          timer = setTimeout(() => {
            if (disposed) return
            if (typeof document !== 'undefined' && document.hidden) {
              schedule(delay)
              return
            }
            void refresh()
          }, delay)
        }
        void refresh().then((ok) => schedule(ok ? 3000 : 8000))
        return () => {
          disposed = true
          clearTimeout(timer)
        }
      }, [refresh])

      const run = useCallback(async (payload, scope = 'page', id) => {
        setBusy(true)
        setError((current) => (current && current.scope === scope ? null : current))
        try {
          const next = await op(payload)
          if (alive.current) {
            setState(next)
            setError((current) => (current && current.scope === scope ? null : current))
          }
          return next
        } catch (failure) {
          if (alive.current) setError({ scope, id, failure })
          return null
        } finally {
          if (alive.current) setBusy(false)
        }
      }, [])

      const onAdd = useCallback(
        async (preset, key, note, extra = {}) => {
          const before = new Set(channelsRef.current.map((entry) => entry.id))
          // Create the channel first (the human still owns the policy), then
          // store the key through the same route the page uses for replacing it.
          const next = await run({ op: 'saveChannel', channel: { preset, note, ...extra } }, 'card', preset)
          if (next === null) return false
          const added = next.channels.find((entry) => !before.has(entry.id))
          if (added === undefined) return false
          const stored = await run({ op: 'setKey', channel: added.id, key }, 'card', added.id)
          if (stored !== null) setNotice({ kind: 'good', text: T.keySaved })
          return stored !== null
        },
        [run, T],
      )

      const onSetKey = useCallback(
        async (channel, key) => {
          const ok = await run({ op: 'setKey', channel, key }, 'card', channel)
          if (ok) {
            setNotice({ kind: 'good', text: T.keySaved })
            setAutoKey('')
          }
          return ok
        },
        [run, T],
      )

      const onTest = useCallback(async (channel) => {
        try {
          return await op({ op: 'test', channel })
        } catch (failure) {
          throw Object.assign(new Error(String(failure?.message || failure)), { code: failure?.code })
        }
      }, [])

      const channels = state?.channels ?? []
      channelsRef.current = channels
      const presets = state?.presets ?? []
      const byPreset = new Map()
      for (const channel of channels) {
        if (channel.preset === '') continue
        const list = byPreset.get(channel.preset) ?? []
        list.push(channel)
        byPreset.set(channel.preset, list)
      }
      const presetById = new Map(presets.map((preset) => [preset.id, preset]))
      const custom = channels.filter((channel) => channel.preset === '')

      const onRename = useCallback(
        async (channel, label, purpose, note, model, defaultHeaders) => {
          const ok = await run({ op: 'renameChannel', channel, label, purpose, note, model, defaultHeaders }, 'card', channel)
          return ok !== null
        },
        [run],
      )

      const onAddAnother = useCallback(
        async (preset, label, purpose, note) => {
          const before = new Set(channels.map((entry) => entry.id))
          const next = await run({ op: 'saveChannel', channel: { preset, label, purpose, note } }, 'card', preset)
          if (next === null) return false
          const added = next.channels.find((entry) => !before.has(entry.id))
          if (added !== undefined) {
            setAutoKey(added.id)
            setNotice({ kind: 'good', text: fill(T.accountAdded, { name: added.name }) })
          }
          return true
        },
        [run, T],
      )
      // Stable order: the catalog order, never re-sorted, so a card cannot jump
      // to another cell while the user is aiming at it.
      const visible = allPlatforms ? presets : presets.slice(0, 6)
      const hiddenCount = Math.max(0, presets.length - 6)
      const refreshError = error && error.scope === 'refresh' ? error : null

      return h(
        'div',
        { className: 'kr-page' },
        h(
          'div',
          { className: 'kr-inner' },
          h(
            'div',
            null,
            h('div', { className: 'kr-title' }, T.title),
            h('div', { className: 'kr-sub' }, T.subtitle),
            h('div', { className: 'kr-safety' }, T.safety),
          ),
          h(
            'div',
            { className: 'kr-steps' },
            ...[1, 2, 3].map((step) =>
              h('span', { className: 'kr-step', key: step }, h('b', null, String(step)), step === 1 ? T.step1 : step === 2 ? T.step2 : T.step3),
            ),
          ),
          refreshError
            ? h(
                'div',
                { className: 'kr-note bad', role: 'alert' },
                h('span', { className: 'grow' }, `${T.refreshFailed} ${refreshDetail(refreshError.failure, T) || explain(refreshError.failure, T)}`),
                h('button', { className: 'kr-btn', type: 'button', onClick: () => void refresh() }, T.retry),
              )
            : null,
          notice
            ? h(
                'div',
                { className: `kr-note${notice.kind === 'good' ? ' good' : ''}`, role: 'status' },
                h('span', { className: 'grow' }, notice.text),
                h('button', { className: 'kr-btn ghost', type: 'button', 'aria-label': T.noticeClose, onClick: () => setNotice(null) }, '×'),
              )
            : null,
          h(
            'div',
            null,
            h(
              'div',
              { className: 'kr-sec-head' },
              h('div', { className: 'kr-sec-title' }, T.platforms),
              custom.length > 0 ? h('span', { className: 'kr-help' }, `${custom.length} ${T.customCount}`) : null,
            ),
            h(
              'div',
              { className: 'kr-grid', style: { marginTop: '10px' } },
              ...visible.flatMap((preset) => {
                const list = byPreset.get(preset.id) ?? []
                const main = h(PlatformCard, {
                  key: preset.id,
                  preset,
                  channel: list[0],
                  T,
                  locale,
                  busy,
                  autoKey: autoKey === (list[0]?.id ?? preset.id),
                  error,
                  onAdd,
                  onSetKey,
                  onClearKey: async (id) => {
                    if (await run({ op: 'clearKey', channel: id }, 'card', id)) setNotice({ kind: 'badless', text: T.keyCleared })
                  },
                  onDelete: async (id) => {
                    if (await run({ op: 'deleteChannel', channel: id }, 'card', id)) setNotice({ kind: 'badless', text: T.platformDeleted })
                  },
                  onTest,
                  onDismissError: () => setError(null),
                  onRename,
                  onAddAnother,
                  onUse: insert,
                })
                const extras = list.slice(1).map((channel) =>
                  h(PlatformCard, {
                    key: channel.id,
                    preset: presetById.get(channel.preset) ?? preset,
                    channel,
                    T,
                    locale,
                    busy,
                    autoKey: autoKey === channel.id,
                    error,
                    standalone: true,
                    onAdd: () => {},
                    onSetKey,
                    onClearKey: async (id) => {
                      if (await run({ op: 'clearKey', channel: id }, 'card', id)) setNotice({ text: T.keyCleared })
                    },
                    onDelete: async (id) => {
                      if (await run({ op: 'deleteChannel', channel: id }, 'card', id)) setNotice({ text: T.platformDeleted })
                    },
                    onTest,
                    onDismissError: () => setError(null),
                    onRename,
                    onAddAnother,
                    onUse: insert,
                  }),
                )
                return [main, ...extras]
              }),
              ...custom.map((channel) =>
                h(PlatformCard, {
                  key: channel.id,
                  preset: { id: channel.id, name: channel.name, tagline: channel.tagline, keyUrl: channel.keyUrl, keyHow: channel.keyHow, example: channel.example },
                  channel,
                  T,
                  locale,
                  busy,
                  autoKey: autoKey === channel.id,
                  error,
                  onAdd: () => {},
                  onSetKey,
                  onClearKey: async (id) => {
                    if (await run({ op: 'clearKey', channel: id }, 'card', id)) setNotice({ kind: 'badless', text: T.keyCleared })
                  },
                  onDelete: async (id) => {
                    if (await run({ op: 'deleteChannel', channel: id }, 'card', id)) setNotice({ kind: 'badless', text: T.platformDeleted })
                  },
                  onTest,
                  onDismissError: () => setError(null),
                  onRename,
                  onAddAnother: async () => false,
                  onUse: insert,
                }),
              ),
            ),
            hiddenCount > 0
              ? h(
                  'div',
                  { style: { marginTop: '8px' } },
                  h(
                    'button',
                    { className: 'kr-btn ghost', type: 'button', 'aria-expanded': allPlatforms, onClick: () => setAllPlatforms((open) => !open) },
                    allPlatforms ? T.less : fill(T.morePlatforms, { n: hiddenCount }),
                  ),
                )
              : null,
          ),
          h(Orphans, { state, T, busy, run }),
          h(
            'div',
            { className: 'kr-fold' },
            h(
              'button',
              { className: 'kr-fold-head', type: 'button', 'aria-expanded': customOpen, onClick: () => setCustomOpen((open) => !open) },
              h('span', { className: 'kr-sec-title' }, customOpen ? T.customHide : T.custom),
              h('span', { className: 'kr-help' }, customOpen ? '−' : '+'),
            ),
            customOpen
              ? h(CustomForm, {
                  T,
                  busy,
                  error,
                  onDismissError: () => setError(null),
                  onCreate: async (channel, key) => {
                    const before = new Set(channelsRef.current.map((entry) => entry.id))
                    const next = await run({ op: 'saveChannel', channel }, 'custom')
                    if (next === null) return false
                    const added = next.channels.find((entry) => !before.has(entry.id))
                    if (added === undefined) return false
                    const stored = await run({ op: 'setKey', channel: added.id, key }, 'custom', added.id)
                    if (stored !== null) setNotice({ kind: 'good', text: T.keySaved })
                    return stored !== null
                  },
                  onClose: () => setCustomOpen(false),
                })
              : null,
          ),
          h(
            'div',
            { className: 'kr-fold' },
            h(
              'button',
              { className: 'kr-fold-head', type: 'button', 'aria-expanded': callsOpen, onClick: () => setCallsOpen((open) => !open) },
              h('span', { className: 'kr-sec-title' }, T.calls),
              h('span', { className: 'kr-help' }, callsOpen ? '−' : '+'),
            ),
            callsOpen ? h(Calls, { calls: state?.calls ?? [], T }) : null,
          ),
          h('div', { className: 'kr-foot' }, T.footnote),
        ),
      )
    }

    async function insertIntoComposer(ctx, text) {
      const layout = typeof ctx.get === 'function' ? ctx.get('layout') : undefined
      try {
        layout?.selectPanel?.('conversation')
      } catch {
        // switching is best effort; the composer may already be mounted
      }
      const find = () => document.querySelector('div[contenteditable="true"][role="textbox"]')
      const deadline = Date.now() + 1600
      let editor = find()
      while (editor === null && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 80))
        editor = find()
      }
      if (editor !== null) {
        editor.focus()
        try {
          const selection = window.getSelection()
          const range = document.createRange()
          range.selectNodeContents(editor)
          range.collapse(false)
          selection?.removeAllRanges()
          selection?.addRange(range)
        } catch {
          // a caret at the default position is still usable
        }
        let inserted = false
        try {
          inserted = document.execCommand('insertText', false, text)
        } catch {
          inserted = false
        }
        if (!inserted) {
          const existing = editor.textContent || ''
          editor.textContent = existing.trim() === '' ? text : `${existing} ${text}`
          editor.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: text }))
        }
        await new Promise((resolve) => setTimeout(resolve, 150))
        if ((editor.textContent || '').includes(text.trim())) return 'filled'
      }
      try {
        await navigator.clipboard.writeText(text)
        return 'copied'
      } catch {
        return 'failed'
      }
    }

    function apply(ctx) {
      let styleElement = document.querySelector(`style[data-plugin-css="${CSS_ID}"]`)
      let ownedStyle = false
      if (!styleElement) {
        styleElement = document.createElement('style')
        styleElement.dataset.plugin = PLUGIN_ID
        styleElement.dataset.pluginCss = CSS_ID
        styleElement.textContent = CSS
        document.head.appendChild(styleElement)
        ownedStyle = true
      }
      const locale = (() => {
        const service = ctx.get('locale')
        const active = service?.getLocale?.().active || 'zh'
        return String(active).toLowerCase().startsWith('zh') ? 'zh' : 'en'
      })()
      ctx.effect(() => {
        const disposers = []
        disposers.push(
          ctx.slots.inject('sidebar.panellist', () =>
            ctx.slots.register({ name: 'sidebar.panellist', id: PLUGIN_ID, order: 24, label: () => TEXT[locale].tab }, KeyrelayIcon),
          ),
        )
        disposers.push(
          ctx.slots.inject('main', () =>
            ctx.slots.register(
              { name: 'main', key: PLUGIN_ID },
              () => h(KeyrelayPage, { locale, insert: (text) => insertIntoComposer(ctx, text) }),
            ),
          ),
        )
        return () => {
          for (const dispose of disposers) {
            try {
              dispose?.()
            } catch {
              // already disposed
            }
          }
          if (ownedStyle && styleElement) styleElement.remove()
        }
      }, 'keyrelay: page')
    }

    return { name: PLUGIN_ID, inject: ['slots'], apply }
  },
})

/* cache-bust 1796970653 */
