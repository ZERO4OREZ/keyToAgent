/**
 * Smoke test for the browser half without a browser.
 *
 * Loads client.js exactly the way the module loader does, runs `apply` against
 * a fake slot context, and server-renders the registered page so a broken
 * element tree, a hook misuse or an undefined reference fails here instead of
 * blanking the slot in the app.
 *
 * React comes from the local Knotion checkout only because a browserless run
 * needs some React; the app supplies its own through the module table.
 */
import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'

const require = createRequire(import.meta.url)
const React = require('react')
const ReactDOMServer = require('react-dom/server')

const loaded = []
globalThis.window = { __ModuleLoader__: { load: (definition) => loaded.push(definition) } }

const styleElements = []
globalThis.document = {
  querySelector: () => null,
  createElement: () => {
    const element = { dataset: {}, textContent: '', remove() {} }
    styleElements.push(element)
    return element
  },
  head: { appendChild() {} },
}

await import(pathToFileURL('/Users/hikalin/code/keyToAgent/client.js').href)
assert.equal(loaded.length, 1, 'client.js must register exactly one module')
const definition = loaded[0]
assert.equal(definition.id, '@local/keyrelay')

const registered = []
const plugin = definition.factory((name) => {
  if (name === 'react' || name === 'react/jsx-runtime') return React
  throw new Error(`unexpected client module import: ${name}`)
})
assert.equal(plugin.name, 'keyrelay')
assert.deepEqual(plugin.inject, ['slots'])

const ctx = {
  get: (name) => (name === 'locale' ? { getLocale: () => ({ active: 'zh' }) } : undefined),
  effect: (fn) => {
    const dispose = fn()
    return typeof dispose === 'function' ? dispose : () => {}
  },
  slots: {
    inject: (key, callback) => {
      const dispose = callback()
      return typeof dispose === 'function' ? dispose : () => {}
    },
    register: (options, component) => {
      registered.push({ options, component })
      return () => {}
    },
  },
}

plugin.apply(ctx)
assert.equal(registered.length, 2, 'the page must register a sidebar entry and a main panel')
assert.equal(registered[0].options.name, 'sidebar.panellist')
assert.equal(registered[0].options.id, 'keyrelay')
assert.equal(registered[1].options.name, 'main')
assert.equal(registered[1].options.key, 'keyrelay')

const icon = ReactDOMServer.renderToStaticMarkup(React.createElement(registered[0].component, { size: 18, active: true }))
assert.match(icon, /<svg/i, 'the sidebar icon must render as SVG')

const page = ReactDOMServer.renderToStaticMarkup(React.createElement(registered[1].component, { locale: 'zh' }))
assert.ok(page.length > 400, 'the page must render content')
assert.match(page, /KeyToAgent/, 'the page must show the product name')
assert.match(page, /选平台/, 'the page must show the three onboarding steps')
assert.match(page, /常用平台/, 'the page must show the platform section')
assert.match(page, /进阶/, 'the advanced form must stay folded by default')
assert.match(page, /同一账号的程序/, 'the safety caveat must be visible without opening a fold')
assert.equal(page.includes('永远'), false, 'the copy must not promise that a key is unreadable on this machine')
assert.equal(page.includes('custom'), false, 'no hardcoded English may leak into the Chinese page')

const english = definition.factory((name) => {
  if (name === 'react' || name === 'react/jsx-runtime') return React
  throw new Error(`unexpected client module import: ${name}`)
})
const englishCtx = { ...ctx, get: (name) => (name === 'locale' ? { getLocale: () => ({ active: 'en' }) } : undefined), slots: { inject: ctx.slots.inject, register: (options, component) => {
  registered.push({ options, component })
  return () => {}
} } }
registered.length = 0
english.apply(englishCtx)
const enPage = ReactDOMServer.renderToStaticMarkup(React.createElement(registered[1].component, { locale: 'en' }))
assert.match(enPage, /KeyToAgent/, 'the page must follow the active locale')
assert.match(enPage, /Pick a platform/)
assert.equal(/[\u4e00-\u9fff]/.test(enPage), false, 'the English page must not fall back to hardcoded Chinese')

console.log('  ok   client.js registers one module under the package name')
console.log('  ok   the sidebar entry and main panel register with the expected ids')
console.log('  ok   the icon renders as SVG')
console.log('  ok   the page server-renders in Chinese and English')
