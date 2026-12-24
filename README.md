# scrub-errors.py, checked against Sentry

**Live page:** https://roboht.github.io/betterstack-scrub-studio/

Better Stack's [guide for moving off Sentry](https://betterstack.sh/releases/latest/agent-setup/from-error-tracking.md) runs `scrub-errors.py` so that whatever Sentry was hiding stays hidden. I made small Ruby, Python, Node and Laravel apps fail, sent the same errors through Sentry's own scrubber and through the script, and wrote a small patch for the places where they disagree.

![Better Stack's own error list after following the guide. The first error is named O[Filtered].](docs/production/error-list-today.png)

## What I found

The passwords, tokens and headers in these errors come out the same in both. Two things don't.

1. **The script rewrites error names and messages, which Sentry leaves alone.** It looks for `auth` and `token` inside words and treats the `::` of a class name as a colon. So `OAuth2::Error` is stored as `O[Filtered]`, `Unauthorized: session expired` as `Un[Filtered] expired`, and `VerifyCsrfToken::handle`, which is in the stack trace of every page in a new Laravel 12 app, as `Verify[Filtered]`. The package list loses the versions of `google-auth`, `jsonwebtoken`, `tiktoken` and others. This happens before anything is stored, so it can't be undone later, and an error whose name changes also lands in a different group.
2. **It lets one time codes through.** Sentry hides `otp` and `two_factor` by default.

## The patch

[`python/scrub-errors.diff`](python/scrub-errors.diff) removes six lines and adds nine. [`python/scrub_errors_patched.py`](python/scrub_errors_patched.py) is the whole script with the patch, used in the same way with the same options.

- In text, `auth` no longer counts when it is part of a word such as Unauthorized, authenticated or author.
- In text, the `::` of a class name no longer counts as a colon between a name and its value.
- The list of installed packages keeps its version numbers.
- `otp` and `two_factor` are hidden.

## How it was tested

| Test | Sentry | Today | Patched |
|---|---|---|---|
| Method names rewritten, out of 38,482 in a new Laravel 12 app and its packages | 0 | 377 | 0 |
| Module names rewritten, out of 1,109 loaded with the oauth2, jwt, faraday, rack and sentry-ruby gems | 0 | 28 | 0 |
| Secrets hidden, out of 46,128 strings that spell 3,844 secret names in every common style | not run | 40,700 | the same 40,700 |
| Secrets hidden in 80 strings from an AI agent that never saw the rules | 70 | 56 | 56 |
| Harmless strings left alone, out of 80 from the same agent | 17 | 59 | 66 |
| Time for the large Laravel error, native engine on an M6 Mac mini | not run | 0.88 ms | 0.89 ms |

- **Events from the real SDKs.** Seven errors from small test apps, captured as `sentry-ruby`, `sentry-sdk`, `@sentry/node` and `sentry-laravel` sent them. Some are raised by libraries (oauth2, Flask, jsonwebtoken) and some by the apps. Only my folder names, host name and device details were replaced, see [`capture/clean.py`](capture/clean.py).
- **Real Sentry.** [`python/sentry_results.py`](python/sentry_results.py) uses [`sentry-relay`](https://pypi.org/project/sentry-relay/), the scrubber Sentry publishes, with the settings of a new project.
- **Real VRL.** The page runs [Better Stack's VRL fork](https://github.com/BetterStackHQ/vrl) compiled to WebAssembly, see [`engine`](engine).
- **Production.** I sent the same seven errors to three apps in my own Better Stack account, one with no scrubbing, one set up by the guide and one with the patch. The tests check that every stored value and every group ID is what the engine on the page gives.

- **The live page.** I went through all seven errors, the box for your own event (invalid JSON, HTML, a Go struct dump and 4,000 fields), the patch and every link in a browser at 1280 and 390 pixels wide, in light and dark mode. Screenshots are in [`docs/uat`](docs/uat).

I scored the agent's strings after each change to the patch. The number of secrets hidden never moved. The number of harmless strings left alone was 67 at first and went to 66 when I made the rule for colons stricter about secrets.

```bash
npm install
npm test                                  # engine against production, options, page
python3 -m unittest discover tests        # scripts, programs and patch fit together
pip install sentry-relay==0.10.4
python3 python/sentry_results.py --check  # Sentry's side
npm run dev
```

## What the patch doesn't fix

- Names with a single colon still lose their end, such as the module `jsonwebtoken:verify` in Node and the selector `signInWithEmail:password:completion:` on iOS.
- A logged line such as `InvalidTokenError: Signature has expired` still loses its start.
- Sentry leaves tags and source code alone and the script doesn't. That looks like a choice, so I kept it.
- In request bodies and local variables, Sentry blanks a whole string as soon as it sees a word such as password. The script only cuts out the value, so it hides fewer secrets there and ruins far less text.

## What the first version got wrong

I published a different version of this page and patch on December 22, 2026, and I never compared it with Sentry. These claims were wrong.

- It called `session_id` cookies and Stripe keys a miss. Sentry's defaults let both through as well.
- It called `author` a false alarm everywhere. Sentry hides it in request bodies and local variables too.
- It said secrets more than six levels deep get through. A `password` field is hidden at any depth.
- It ran an imitation of VRL that I had written in TypeScript, and its 421 line rewrite of the script was 5 to 11 times slower.

`fixtures/scrub-errors-cc2c08f7474a.py` and the programs built from it belong to Better Stack and are here so the tests can run. The engine keeps VRL's MPL 2.0 license. I don't work at Better Stack or Sentry.
