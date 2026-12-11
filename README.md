# KeyToAgent

The agent gets a capability, not a credential. Three steps: pick a platform, paste the key once, say what you want.

- **Host half** (`index.js`): channel policy and keys live in `ctx.credentials` records; one `keytoagent` tool (`channels`, `setup`, `call`, `git-push`, `audit`) sends allowlisted requests and never returns a key; one `POST /api/keyrelay/op` route serves the page.
- **Browser half** (`client.js`): a KeyToAgent page opened from the sidebar entry `keyrelay`, for creating channels and storing or clearing their keys.
- **Secrets at rest**: channel keys are sealed with AES-256-GCM (`k1:` records) before they touch the credential file; the wrapping key lives in the macOS Keychain (service `keytoagent-master`), with a 0600 fallback file. Legacy clear-text records are resealed on first use. Do not run an older build against sealed records — it would send the ciphertext as the key.
- **Cross-session**: channels and keys live in the credential store, so every conversation shares them. A dynamic `key-channel` skill (registered by this bundle) lists the live channels — number, id, spoken name, purpose, origin, methods, path prefixes, key readiness — so a new session knows what it may use without asking. A human can refer to a channel by its stable number ("1", "#1", "1 号"), its id, or its name. Each ready card's "Fill the composer" button switches to the conversation and writes the exact sentence 「用 /key-channel 1 号通道」 into the composer. Every channel can carry a note recording what that key may or may not do, and the usage log names the channel number and name that was used. One platform can hold several named channels with different keys.

Keys are written to the local credential store only. The model sees channel ids, request results and redaction counts — never the key.

Full user, mechanism and limitation notes: `docs/DETAIL.md`. The longer design argument lives in `docs/mechanism.md`.

## Development

- `node tests/contract.test.mjs` — Host contract against a fake credential store and a local fake platform (28 checks).
- `node tests/adversarial.test.mjs` — 51 adversarial checks: path escapes, header smuggling, derived-secret echo, binary bodies, slow bodies, permission widening, orphan records.
- `docs/audit.md` — the production review report: what was verified, what was fixed, what remains a known limit.
- `node tests/client-render.test.mjs` — loads `client.js` like the module loader does and server-renders the page in both locales.
- `node harness/server.mjs` — a local stand-in for the Web client: serves the real `client.js` plus the real op route over a fake store, so the page can be opened, clicked and screenshotted in a browser without the app's login session (`http://127.0.0.1:4789/harness.html`).
