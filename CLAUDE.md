# CLAUDE.md

## Project Overview

WildcatSage (ChatSage) bot management web UI. Static site in `public/` (plain
HTML + ES modules, no build step) with an Express app in `functions/` deployed
as a Cloud Function. Sister project: **chatvibes-web-ui** (WildcatTTS), which
shares the same design system and the same Post-Industrial theme.

- `public/*.html` pages: `index`, `dashboard`, `auth-complete`, `auth-error`, `404`
- `public/js/` ES modules; `dashboard.html?dev=true` renders with mock data
  (`js/dev-mocks.js`), no Twitch login needed
- `functions/` Node.js Cloud Function (`npm run build` / `npm run lint` there)

## CSS Architecture (shared with chatvibes-web-ui)

Bootstrap is **not loaded**. The `.btn`, `.card`, `.form-*`, `.row`, `.mb-*`
class names in the markup are Bootstrap naming only; every definition lives in
these files, loaded in this order:

| Layer | File | Role |
|-------|------|------|
| 1 | `public/styles/reset.css` | normalize; loaded first on every page |
| 2 | `public/styles/custom.css` | theme: tokens, Post-Industrial look, component re-theming |
| 3 | `public/styles/design-system.css` | **shared** Wildcat design system: `--wc-*` tokens, `wc-*` components, utility shim (section 14) |
| 4 | `public/styles/chatsage-specific.css` | app layer, dashboard only: Sage-only markup (command rows, persona form, toast) |

Rules:

- **`design-system.css` is a synced copy; its source is the sibling repo
  `../wildcat-design-system`.** Do not edit the copy here. Edit the source,
  then run `npm run sync:design-system` in this repo and in
  `../chatvibes-web-ui` (it also syncs `public/js/vendor/wc-tabs.js` and
  `scripts/css-snapshot.mjs`), and verify
  each with `npm run css:check`. `npm run check` fails while a copy has
  drifted. Rules for markup only this app has go in `chatsage-specific.css`.
- `!important` is reserved for the utility shim, the `[hidden]` rule, the
  square-corner overrides in `custom.css`, and the colour rules in the shared
  file that must beat one of the shim's own `.text-*` or `.fw-*` utilities
  (the bot status readout and the row-description rules, all documented
  inline). Do not add more.
- Visible states are driven by classes and the `hidden` attribute, never by
  inline `style` attributes written from JS.
- Sharp corners are intentional: `custom.css` overrides the design system's
  `--wc-radius-card` on `.card`, `.btn`, `.form-control`, `.form-select`.

### Verifying CSS changes

There is no visual test suite; the check is a computed-style diff run by
`scripts/css-snapshot.mjs` (Playwright, root `package.json`, `npm install` once
and `npx playwright install chromium-headless-shell` on a fresh machine).

```bash
npm run css:baseline   # on a clean checkout, before the change
npm run css:check      # after the change; exit 1 on any difference
```

It serves `public/`, loads every page in `scripts/css-snapshot.config.json` at
1440px (above the `--wc-page-w` cap), 1100px and 400px in both themes (the dashboard through `?dev=true` with the
add-forms opened), disables transitions, and records `getComputedStyle` for
every element. Expect zero differences unless the change is meant to be
visible; when markup changes on purpose, re-save the baseline. The baseline
lives in `.css-baseline/` and is not committed. The script is synced from
`../wildcat-design-system` like the stylesheet; only the config is local.

## Conventions

- Commit messages describe the code change only.
- `main` is the primary branch.
- `https://bot.wildcat.chat` is the one origin for sign-in and the session. The
  `CALLBACK_URL` and `FRONTEND_URL` secrets name it, `index.html` starts
  sign-in on it and `js/api.js` calls it, and `app.wildcat.chat` redirects to
  it. The OAuth state cookie is host-only and the session lives in
  `localStorage`, so all four have to agree; change them together.
- The OAuth state cookie (`functions/src/auth/state.ts`) carries a MAC made with
  a key from the session secret. The callback rejects a cookie with no MAC or a
  wrong MAC. The cookie of an import names the AltStream channel that receives
  the copy. Never read a field from this cookie before `consumeState()` accepts
  it. Add each new payload field to `stateMac()`.
- Channel-scoped Firestore documents (timers, custom commands, command
  settings, auto-chat, language, check-in, personas, game configs) are keyed by the
  broadcaster's ID via `channelDocKey(req.user)` in
  `functions/src/utils/channelKey.ts`, never by login. The ID is the Twitch
  user ID, or `as:<id>` for an AltStream channel. The login is stored on
  the parent document as `channelName` for readability only. The bot reads the
  same keys (`twitch-knowledge-bot/src/lib/channelKey.js`); change both
  together.
- The dashboard serves two platforms, `twitch` and `altstream`. The helpers are
  `functions/src/utils/platform.ts` and `public/js/platform.js`, and the bots use the
  same scheme (`twitch-knowledge-bot/src/lib/platform.js`, `tts-twitch/src/lib/platform.js`).
  Change all of them together. Twitch keys stay bare. AltStream keys have the prefix
  `as:` (channel key and session `userId` are `as:<id>`). A `managedChannels` document
  carries `platform` and `platformUserId`, and `channelName` stays the bare login. Use
  `platformOf`, `withPlatform`, `stripPlatform`, and `platformCapabilities`, not a
  regex on an ID. The session JWT carries a `platform` claim only for AltStream. A
  token with no claim is Twitch.
- Sign-in goes through the auth-provider seam (`functions/src/auth/provider.ts`,
  registered in `providers.ts`). AltStream signs in at `POST /auth/altstream/token`
  with a pasted bot token (`as_bot_...`). The provider makes four checks. The token has
  the right shape. AltStream knows the token and has not revoked it. The owner of the
  channel has the `broadcaster` role. If AltStream names a creator of the token,
  that creator is the owner. A first sign-in needs the document `altstreamApprovals/{login}`
  (`twitch-knowledge-bot/scripts/approve-altstream-channel.js` writes it). The sign-in
  then creates `managedChannels/as:<id>`, deletes the approval and stores the token at
  `users/{as:<id>}/private/altstream`. Never log the token. The route has a limit per IP
  (5 a minute) and a limit for the whole service (30 a minute). An approval works one
  time. To revoke a channel, delete its `managedChannels` document.
- `/api/auth/status` re-checks an AltStream session against the stored token, with a
  five-minute cache. A removed token gives 401 with `altstream_token_revoked` or
  `altstream_token_missing`. If AltStream does not answer, the session stays.
- `POST /api/bot/add` and `/remove` for AltStream (`api/bot.altstream.ts`) register or
  remove the proxy subscription (consumer `sage`) in `functions/src/altstream/proxy.ts`.
  Every AltStream HTTP call goes through that file or `altstream/client.ts`. Add
  registers first, then sets `isActive`. If the proxy refuses, the answer is 502
  `altstream_proxy_failed`. Remove sets `isActive` to false first.
- A route that calls Twitch must use `requireTwitchSession` or `requireCapability(...)`
  from `auth/platform.middleware.ts`. They answer an AltStream session with 403 and
  `code: "platform_unsupported"`. An internal route that the bot calls answers 400 with
  the same code. The page hides what a platform lacks with `data-capability` and
  `data-platform-only`, from the `capabilities` that `/api/auth/status` returns. An
  AltStream channel picks its check-in reward in AltStream (`altstreamRewardId`).
- Import from Twitch (`api/import.router.ts`, `altstream/importTwitch.ts`) copies the
  setup of the same owner's Twitch channel to the `as:` key. The copy runs in the OAuth
  callback, after the owner signs in with Twitch with no scopes. It creates only missing
  documents. It copies commands, check-in text, timers, auto-chat, language, response
  style, persona, game configs, timed games, and quotes. It never copies Twitch tokens,
  memories, chatter data (player stats, translations, check-in counters), or the state
  of the running bot. The check-in copy has no reward and starts off. A channel can
  import once (`importedFromTwitch`).
- AltStream settings are `ALTSTREAM_API_BASE`, `ALTSTREAM_PROXY_URL`, and
  `ALTSTREAM_PROXY_ADMIN_SECRET`, or `ALTSTREAM_PROXY_ADMIN_SECRET_NAME` (a Secret
  Manager path, which wins). Without the proxy URL or secret, the proxy calls are
  skipped with a warning.

## Written Documentation

All written documentation must pass through the Simple English skill: https://github.com/AminBlg/SimpleEnglish. Documentation includes docs pages, READMEs, `CLAUDE.md` files, help text in the UI, and commit messages.

1. Before you write documentation, read `skills/simple-english/SKILL.md` in that repository. If the skill is not installed, clone the repository first.
2. Write the English text, then translate it. A translation follows the English text and does not get its own rewrite.
3. Before you commit, lint the English text with `python3 evals/ste_lint.py --type descriptive <file>` from the skill repository. For steps, use `--type procedural`.
4. If the linter reports a violation, correct the text and lint it again.

The rules do not apply to code, identifiers, or the chat messages that the bot writes in its own voice. The skill does not cover brand writing, and those messages are brand writing.
