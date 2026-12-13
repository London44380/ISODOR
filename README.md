# ISODOR

Authorization-diff checker for **IDOR / broken access control** testing, with optional **subdomain enumeration**, **path brute-forcing**, automatic **login** to obtain a session cookie, and an interactive **evidence-collection** mode. Single file, pure Python 3.10+ standard library, no dependency: `isodor.py`.

```
#####  ####  ###  ####   ###  ####
  #   #     #   # #   # #   # #   #
  #    ###  #   # #   # #   # ####
  #       # #   # #   # #   # #  #
##### ####   ###  ####   ###  #   #
  Authorization-diff & evidence toolkit
```

![Demo: --paths + --diff against a disposable local test server](docs/demo.gif)

## Legal and ethical use

Use this tool **only** on systems you are explicitly authorized to test: a written pentest contract, an in-scope bug bounty program, or your own lab. Subdomain enumeration and path brute-forcing generate real traffic against real hosts (DNS lookups and HTTP requests) — only point them at a scope you were actually given. Unauthorized testing is illegal in most jurisdictions.

Built-in safeguards:

- `--i-am-authorized` is mandatory; without it the tool prints a reminder and exits.
- Each run prints a legal reminder and appends the target and UTC date to `authorized_runs.log`.
- You must pick at least one mode (`--diff`, `--subdomains`, `--paths`, or `-C`/`--combo`) — nothing runs by accident.
- `--diff`'s endpoint list is scope-locked to the same host as `--target`; no login/MFA bypass. You give the cookies/tokens of the roles to compare yourself, or let isodor submit a real login with credentials you already hold and are authorized to use (`--login-user`/`--login-pass`, see below) — it only ever submits a normal login, never guesses or brute-forces one.
- The diff report never stores or shows response bodies — only status, size and a SHA-256 digest.
- Default rate is 2 req/s (`--rps`), shared by every mode. Redirects are not followed.
- Wildcard-DNS and soft-404 detection (see below) cut down on false positives instead of flooding the report.
- Only `GET/HEAD/OPTIONS` are replayed in `--diff` unless you pass `--allow-unsafe-methods` (state-changing requests would be sent twice).

Respect your program's rules (rate limits, out-of-scope assets, data handling). If you find real personal data exposure, stop and report it; do not keep exploring.

## Usage

`--target` accepts a bare host, an IP address, or a full URL — a bare value gets `--scheme` (default `https`) prepended:

```bash
# subdomain enumeration + path brute-force with the built-in small wordlists
python3 isodor.py --target example.com --i-am-authorized --subdomains --paths

# same, with your own wordlist for both (SecLists, etc.) via one flag
python3 isodor.py --target example.com --i-am-authorized -C subdomains-top1000.txt

# different wordlists per mode
python3 isodor.py --target example.com --i-am-authorized \
  --subdomains --subdomain-wordlist subs.txt \
  --paths --path-wordlist paths.txt

# IDOR diff: authenticated vs unauthenticated
python3 isodor.py --target https://app.example.com --i-am-authorized \
  --diff --endpoints endpoints.txt --auth-cookie 'session=XXXX'

# everything at once, through Burp/ZAP, against an IP
python3 isodor.py --target 203.0.113.5 --scheme https --i-am-authorized \
  --paths -C wordlist.txt --diff --endpoints endpoints.json \
  --auth-header 'Authorization: Bearer TOKEN_A' \
  --alt-header  'Authorization: Bearer TOKEN_B' --alt-label user-b \
  --proxy http://127.0.0.1:8080 --insecure --rps 1
```

`--insecure` only skips TLS verification to accept your interception proxy's certificate; it never applies to the target itself. It's opt-in, off by default — the same idea as curl's `-k`.

### Modes

| Flag | What it does | Needs |
|---|---|---|
| `--subdomains` | DNS-brute-forces `<word>.<target host>`, reports what resolves (+ one HTTP status per hit) | a hostname target (not a bare IP) |
| `--paths` | HTTP-brute-forces `<word>` under `--target`, reports non-404 hits | - |
| `-C`/`--combo WORDLIST.txt` | shortcut: that one file feeds **both** `--subdomains` and `--paths`, enabling both automatically. On an IP target, subdomain enum is skipped (not applicable) and only `--paths` runs. A specific `--subdomain-wordlist`/`--path-wordlist` still overrides it for that one mode | - |
| `--diff` | the original authorization-diff/IDOR check, or a no-authentication check (see below) | `--endpoints`; credentials are optional |

Any combination can run in the same invocation; at least one mode is required.

Without `--subdomain-wordlist`/`--path-wordlist`/`-C`, a small built-in default list is used (~40 common names each) — enough to try the tool, not a substitute for a real wordlist (e.g. from SecLists) for actual coverage.

**False-positive guards**: before brute-forcing, the tool probes one random, unlikely name/path. If it resolves (wildcard DNS) or returns success (soft-404/catch-all page), it warns you and filters out further results that just match that same baseline, instead of reporting every single candidate as a "hit".

**Stopping early**: `--subdomains` and `--paths` can take a long time on a real wordlist. Press Ctrl+C anytime during either scan to stop just that scan — not the whole run — and keep whatever was found up to that point; the rest of the invocation (pivot picker, `--paths`/`--diff`, reporting) continues normally with those partial results.

Wordlist files: one entry per line, blank lines and `#` comments ignored; `--path-wordlist` entries may have a leading `/`, it's stripped.

### Pivoting onto a discovered subdomain

As soon as `--subdomains` finds candidates and `--paths`/`--diff` also run in the same invocation, isodor opens a numbered picker on its own — no flag needed, the same way [ISCSICSI](https://forgejo.london.li/London088/ISCSICSI) goes straight from discovery to its own picker:

```
Choose a subdomain to pivot --paths/--diff onto:
  1. api.example.com
  2. www.example.com
  3. keep original target (example.com)
>
```

The chosen host becomes the target for `--paths`/`--diff` for the rest of that run (`--endpoints` must then target that same host, or it's refused as out of scope). The prompt still appears with a single candidate (it's always a real choice: that host, or keep the original), but is skipped entirely under wildcard DNS (the candidate list isn't real subdomains there) or with `--auto` (see below), which always keeps the original target.

Endpoint files (for `--diff`):

```
# endpoints.txt
GET /api/users/1
GET /api/invoices/42
```
```json
[{"method": "GET", "url": "/api/users/1"}]
```

Passing credentials on the command line leaves them in your shell history; prefer a space-prefixed command or an environment-expanded value.

### No authentication required

Omit both `--auth-header` and `--auth-cookie` and `--diff` still runs, just differently: there is no baseline identity to compare against, so each endpoint gets **one** anonymous request instead of two, and is simply classified as reachable or not:

```bash
python3 isodor.py --target https://app.example.com --i-am-authorized \
  --diff --endpoints endpoints.txt
```

`--alt-*` has no effect in this mode (there is nothing to compare it against) and is ignored with a warning if given alongside no baseline credentials.

### Automatic login (`--login-*`), instead of giving a cookie by hand

Instead of pasting a session cookie copied out of a browser, isodor can submit a real login itself with credentials you already hold and are authorized to use, and keep the session cookie it gets back. This is a normal login submitted on your behalf — never a login/MFA bypass, never a guessed or brute-forced credential.

```bash
# baseline identity: isodor logs in itself instead of --auth-cookie
python3 isodor.py --target https://app.example.com --i-am-authorized \
  --diff --endpoints endpoints.txt \
  --login-url /login --login-user alice --login-pass 's3cret!'

# two real accounts compared, login form protected by a hidden CSRF token
python3 isodor.py --target https://app.example.com --i-am-authorized \
  --diff --endpoints endpoints.json \
  --login-url /login --login-csrf-field csrf_token --login-user-field email \
  --login-user alice@example.com --login-pass 's3cret!' \
  --alt-login-user bob@example.com --alt-login-pass 'other-pw!' --alt-label user-b
```

- `--login-url` is required to use this; `--login-user`/`--login-pass` (baseline) and/or `--alt-login-user`/`--alt-login-pass` (second role) replace `--auth-*`/`--alt-*` respectively — giving both for the same role is refused.
- `--login-method` (`GET`/`POST`, default `POST`), `--login-json` (send a JSON body instead of form-urlencoded), `--login-user-field`/`--login-pass-field` (form field names, default `username`/`password`), `--login-field name=value` (extra static field, repeatable).
- `--login-csrf-field NAME`: if the login form carries a hidden CSRF token, isodor GETs `--login-url` first to read `<input name="NAME" value="...">` and to pick up any cookie that GET itself sets (often tied to the token), then sends both with the login.
- A 4xx/5xx login response is always treated as a rejection, even if the app still sets a cookie on a failed attempt — isodor won't mistake a fresh anonymous session for a logged-in one.

## Verdicts (`--diff`)

| Verdict | Meaning |
|---|---|
| OPEN | No-authentication mode only: the endpoint answered 2xx to a request with no credentials at all. |
| SUSPECT | Baseline/variant mode only: variant got 2xx with identical body hash, or same status and near-identical size (`--size-tolerance`). Possible missing access control. |
| REVIEW | Baseline/variant mode only: variant got 2xx but different content. Possibly partial access, check manually. |
| OK | Variant (or the anonymous request) was denied (401/403/3xx/4xx). |
| INCONCLUSIVE | Baseline not 2xx, a network error, or a 5xx on the variant/anonymous side - a server error is not an access-control decision and is never counted as a denial. |

An OPEN or SUSPECT result can be a legitimately public endpoint. Always confirm manually (in Burp/ZAP) before reporting.

## Evidence collection (`--download`, opt-in, needs `--diff`)

Add `--download` to open an interactive, numbered menu over the OPEN/SUSPECT/REVIEW endpoints found by `--diff`, once it's done. Nothing is ever saved automatically — you pick items one by one, or `a` for all, then `s` to save or `q` to back out:

```bash
python3 isodor.py --target https://app.example.com --i-am-authorized \
  --diff --endpoints endpoints.txt --auth-cookie 'session=XXXX' --download
```

Add `--auto` (`--full-auto`) to skip that menu and save every OPEN/SUSPECT/REVIEW candidate directly, no prompt — the same flag also skips the subdomain-pivot prompt above, keeping the original target instead.

- Files are saved under `--loot-dir` (default `isodor-loot/<host>/<method>/<path>`), capped per file by `--max-loot-bytes` (default 10MiB; the rest of a larger response is drained but not written, and flagged `truncated`).
- `--loot-identity variant` (default) saves the response obtained *without* proper authorization — the actual proof of the finding. `--loot-identity baseline` saves the authenticated one instead. In no-authentication mode there is only one response per endpoint, so it's saved as-is regardless of `--loot-identity`.
- A destination path is always re-checked to stay inside the loot directory before anything is written (defense in depth, even though the path is already sanitized).
- A `manifest.json` next to the files records method/URL/identity/status/size/SHA-256/path for each saved item; the main Markdown report lists the same metadata, never the content.
- The saved files are real response bodies from the target: treat the loot directory as sensitive evidence. Encrypt or delete it once the engagement is closed.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

## Layout

Everything lives in `isodor.py`, in sections: UI/banner, config (CLI, auth gate, wordlists, scope check), HTTP client (proxy, rate limit), auto-login (real login + CSRF token scraping), recon (subdomain DNS enum, path brute-force, wildcard/soft-404 detection), subdomain-pivot picker, comparator (pure diff logic), report (Markdown), loot (evidence menu + safe storage), CLI orchestration.
