# Better Stack Scrub Studio

**Live workbench:** https://roboht.github.io/betterstack-scrub-studio/

Built after hands-on testing of **Better Stack Error Tracking** (`errors.betterstack.com`), the **Better Stack MCP server** (`v3.1.29`), and Better Stack's official Sentry-migration scrubber (`scrub-errors-cc2c08f7474a.py`).

![Better Stack Scrub Studio — Simulator & Diff](docs/uat/uat-01-simulator-desktop.png)

## Why I Built This

When a team moves from Sentry to Better Stack Error Tracking by changing its DSN, Sentry's default server-side data scrubbing does not run automatically in Better Stack. Testing a fresh Python Error Tracking app (`3014801`) with a standard Sentry checkout envelope showed all 7 test secrets (`password`, `card_number`, `ssn`, `Authorization: Bearer JWT`, `Cookie: session_id=...`, URL `?api_key=...`, `extra.stripe_secret`) stored raw in ClickHouse, displayed in the Request tab, and forwarded into the auto-generated AI prompt and AI explanation panels.

Inspecting Better Stack's official migration script (`https://betterstack.sh/releases/latest/agent-setup/scrub-errors-cc2c08f7474a.py`, linked from `agent-setup/from-error-tracking.md`) revealed four concrete issues in the VRL it generates:

1. **Unbounded substring matching clobbers benign telemetry:** `auth` and `token` match as substrings, turning `tags.author`, `tags.authenticated`, `tags.oauth_provider`, `tags.tokenizer`, and `tags.token_type` into `[Filtered]` and corrupting message-based `._pattern` hashes when error messages contain words like `author:`.
2. **Misses `session_id` cookies and modern SaaS/AI keys:** `Cookie: session_id=...` slips past the cookie regex, and Stripe (`sk_live_`/`rk_live_`), AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Anthropic (`sk-ant-`), OpenAI (`sk-proj-`), and Slack (`xox[baprs]-`) credentials are not detected.
3. **6-level JSON-regex ceiling and event-loss fallback:** Running 6-deep nested regexes over `encode_json(.)` silently misses secrets nested deeper than 6 levels (such as Sentry stack frame locals or GraphQL/Redux state), skips booleans, and falls back to `{"scrubbing_failed": true}` if JSON parsing fails.
4. **No visual dry-run, Sentry policy importer, or `._pattern` stability check** inside `Group & transform` before deploying a VRL edit.

## What Is Included

- **Drop-in fixed `python/scrub_errors_fixed.py`** (plus unified diff at [`python/scrub-errors.diff`](python/scrub-errors.diff)): CLI-compatible with `scrub-errors-cc2c08f7474a.py` (`--field`, `--safe-field`, `--pattern`, `--ip-addresses`, `--drop`) plus `--emails` and `--sentry-project-json <file>`. Emits structural arbitrary-depth VRL (`flatten`/`unflatten` with `"__BS_SEP__"`, camelCase-to-snake segment normalization, explicit `exception.values[*].stacktrace.frames[*].vars` scrubbing, 16+ value-level `redact` detectors, trace `KEEP` restoration).
- **Interactive Vue 3 + TypeScript + Tailwind CSS v4 Workbench** (matching Better Stack's frontend stack, with zero `v-html` anywhere for XSS safety):
  - **Diff & Simulator:** 3-way side-by-side comparison (**Better Stack Default** vs **Official `scrub-errors.py`** vs **Fixed VRL**), 6 presets, editable Sentry JSON, `._pattern` SHA-256 stability check, and before/after **AI Prompt Preview**.
  - **Sentry Importer & VRL Compiler:** Paste a Sentry Project API export (`GET /api/0/projects/<org>/<project>/`) to compile production-ready VRL and a `betterstack application update` CLI command.
  - **Live Proof & Diff:** Before/after live screenshots and 18/18 ClickHouse verification matrix captured directly against Better Stack production app `3014801`.
  - **50-Case Eval & Parity Suite:** Runs all 50 deterministic verification cases in the browser and checks byte-for-byte canonical SHA-256 parity with Python.

## Live Better Stack Production Verification

The compiled VRL from `python/scrub_errors_fixed.py` was compiled live by Better Stack's Rust VRL engine (`PATCH /api/v4/applications/3014801` -> `HTTP 200 OK`), followed by live Sentry envelope ingestion and ClickHouse query verification (`POST /api/v3/query`):

| Before (Default Better Stack VRL — 7/7 secrets stored raw) | After (Fixed VRL live on app `3014801` — 18/18 ClickHouse checks passed) |
|---|---|
| ![Before: raw secrets in Better Stack UI](docs/evidence/before-leaked-pii.png) | ![After: scrubbed secrets and preserved author/User-Agent in Better Stack UI](docs/evidence/after-fixed-vrl.png) |

## Testing & Verification

| Suite | Command | Result |
|---|---|---|
| Python CLI, diff & 50-case simulator | `pytest -v` | **64 passed, 0 failed** (Fixed **50/50**, Official **10/50**) |
| TypeScript typecheck | `npm run typecheck` | **0 errors** |
| Vitest unit, XSS safety & Python SHA-256 parity | `npm test` | **16/16 passed** (**50/50** byte-for-byte SHA-256 parity with Python, zero `v-html`) |
| Production bundle | `npm run build` | Clean Vite build (`dist/`) |
| Live Better Stack VRL compiler + ingestion | `PATCH /api/v4/applications/3014801` + `POST /api/v3/query` | `HTTP 200`, **18/18** live assertions passed |
| Live GitHub Pages browser UAT | T3 Chromium across desktop (`1440px`) and mobile (`390px`) | All 4 tabs verified (`docs/uat/`) |

## Running Locally

```bash
# Python drop-in VRL generator & parity suite
pip install pytest
pytest -v
python python/scrub_errors_fixed.py --ip-addresses --emails < fixtures/default-exceptions.vrl

# Vue 3 + TypeScript + Tailwind workbench
npm install
npm run typecheck
npm test
npm run dev
```
