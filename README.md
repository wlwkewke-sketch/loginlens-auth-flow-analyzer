# loginlens

[![CI](https://github.com/kayal-cyber/loginlens-auth-flow-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/loginlens-auth-flow-analyzer/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/loginlens-auth-flow-analyzer?style=social)](https://github.com/kayal-cyber/loginlens-auth-flow-analyzer)

> Reconstruct the authentication timeline from a HAR capture: does the session
> rotate on login, survive logout, or redirect off-site right after sign-in?
> Cookie and token values are never shown, only fingerprints.

During a web test you capture the login flow in Burp or the browser, then
answer three questions by scrolling hundreds of requests and eyeballing
cookie values you should not be eyeballing: did the session identifier change
at login, was it still sent after logout, and where did the post-login
redirect land? `loginlens` answers all three from the HAR file directly, and
writes the timeline into the report.

## Features

- Ordered auth timeline from a HAR file: login page, login attempt (with an
  outcome), MFA step, logout, password-reset request, token endpoint
  (`/oauth/token`, `/oauth2/token`, `/connect/token`, `/token`), token
  refresh, SSO callback (`/oauth/callback`, `/login/callback`, `/saml/acs`),
  and authorization requests (`/authorize`, `/oauth/authorize`). An outcome
  needs evidence (a fresh session cookie, a token-shaped JSON key, or a
  redirect away from the login page); a bare 200 is reported as `unknown`,
  not guessed as success, and reaching an authorization endpoint is never
  counted as a success.
- Session rotation checks across each authentication boundary for session
  cookies and for `Authorization` header values, compared by SHA-256
  fingerprint. The same fingerprint before and after login is a HIGH finding
  (session fixation). Cookies are tracked by name (well-known session names,
  or `--session-cookie`) and by behaviour: an unknown-name cookie issued by
  the auth response, or presented across the login boundary, that is then
  sent on post-auth non-login requests counts as session material, provided
  a candidate value is at least 8 characters (short preference values such
  as `en` or `dark` stay untracked).
  Analytics, CSRF and anti-forgery, preference, bot-management, and
  load-balancer-stickiness cookies are excluded by name, so their staying
  the same across login is not flagged.
- Logout checks: the same credential presented again after logout is HIGH
  only when the response is a 2xx with non-login content (a redirect to
  login, or the login page itself, does not count); a logout response that
  never expires the session cookie is LOW when the old value was not
  accepted again (otherwise the HIGH finding above covers it).
- Step-up gap check: once an MFA step has been presented (the login
  response redirects to an MFA path, or an MFA page/step follows the
  login), a 2xx non-login response presenting session material before an
  MFA success is a HIGH finding. Requests served before any MFA
  presentation, MFA assets, redirects to login, and anonymous requests
  do not count.
- JWT inspection without printing tokens: `Authorization` credentials
  and token-shaped JSON values that decode as JWTs are reported by
  fingerprint, header `alg`, payload claim names (never values), and
  expiry state relative to the HAR entry timestamp. `alg=none` (HIGH),
  a missing `exp` claim, and an already-expired token are flagged.
  Decoding only; no signature is verified and no such claim is made.
- Redirect classification (relative, same-host, external, protocol-relative,
  malformed) with chain following by URL across interleaved asset requests
  (a stylesheet fetched between two 302 hops does not break the chain). An
  external landing right after authentication is flagged, at HIGH severity
  when a redirect parameter on the auth request points at that landing
  target.
- Credential hygiene observed in traffic: passwords in URL query strings
  (CRITICAL over plain HTTP, HIGH over HTTPS), token-like parameters in
  query strings with a value present (HIGH over plain HTTP, LOW over
  HTTPS), session cookies set without `Secure` (loopback hosts excepted:
  `localhost` and `127.0.0.0/8` are a trustworthy secure context) or
  `HttpOnly`, and failed-login responses whose messages differ (possible
  username enumeration; bodies are fingerprinted after per-request values
  such as CSRF fields, request ids, and timestamps are normalized out, so
  a fresh CSRF token alone does not flag).
- Values never leave the capture: cookies, tokens, and passwords appear only
  as 12-hex-character fingerprints, URLs show query parameter names only
  (never values), and token-like path segments (UUIDs, long hex, JWT-shaped
  or long random strings, as in a password-reset link) are fingerprinted in
  timeline and redirect paths. A test asserts no seeded secret appears in
  any output format.
- Configurable classification (`--config` JSON, `--login-path`,
  `--logout-path`, `--mfa-path`, `--password-reset-path`,
  `--session-cookie`) because every app names its auth endpoints differently.
  Keyword matching anchors on whole path tokens, so `/catalog` is never a
  login page.
- SPA success rules (`--success-json-key`, `--success-status`, or config
  `success_json_keys` / `success_statuses`) for auth endpoints that answer
  200 for both outcomes: say which JSON key (dotted paths allowed) or
  status counts as success for your app.
- Human, `--json`, and `--markdown` reports. Malformed HAR entries are
  excluded with one aggregated finding each file instead of crashing the run.

## Why another tool?

Burp Sequencer samples token randomness actively, and header or cookie
checkers grade a single response; neither reconstructs the sequence across
the authentication boundary. `loginlens` is passive and relational: it
follows one credential's fingerprint through login, MFA, and logout in a
capture you already have, and proves rotation, reuse, or an off-site
post-login landing from that sequence. It never sends a request, so the run
adds no traffic to the target.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/loginlens-auth-flow-analyzer
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/loginlens-auth-flow-analyzer
cd loginlens-auth-flow-analyzer
pip install .
```

Requires Python 3.11 or newer. No runtime dependencies.

## Usage

```bash
# Human timeline + findings for one capture
loginlens capture.har

# Machine-readable output for scripts
loginlens capture.har --json

# Markdown report for the engagement notes
loginlens capture.har --markdown

# Every entry in the timeline instead of auth-relevant ones only
loginlens capture.har --all-entries

# Several captures from one engagement, analyzed independently
loginlens before.har after.har

# Apps with unusual auth vocabulary: exact-path overrides
loginlens capture.har --login-path /sso/signin --session-cookie customsess

# Fail CI only on HIGH and above
loginlens capture.har --fail-on high
```

A `--config` JSON file can carry the same overrides plus redirect and
password parameter names:

```json
{
  "login_paths": ["/sso/signin"],
  "logout_paths": ["/sso/signout"],
  "session_cookie_names": ["customsess"],
  "redirect_params": ["dest"],
  "success_json_keys": ["user.id"],
  "success_statuses": [200]
}
```

`success_json_keys` entries are JSON keys (dotted paths allowed) whose
truthy value in an auth response counts as success; `success_statuses` are
exact response statuses below 400 that count on their own. The CLI flags
`--success-json-key KEY` and `--success-status CODE` do the same thing for
one run. A 4xx response is always a failure, whatever these say.

No banner is printed (this tool sends no traffic): report data goes to
stdout and errors to stderr, so JSON stays pipeable. Exit codes: `0` when no
finding reaches the `--fail-on` threshold (default `low`), `1` when findings
do, `2` on usage/input errors such as a missing file or a file that is not a
HAR document. With several files, an input that cannot be analyzed makes the
whole run exit `2`, even if another file produced findings.

## Example output

Run against `tests/fixtures/example.har` (a synthetic capture: the session
cookie is not rotated at login, the post-login redirect leaves the site, and
the same cookie is sent again after logout):

```text
3 things need your attention (2 high, 1 medium).

=== example.har ===
Entries: 5 parsed, 0 malformed (of 5 total)
Auth events: login_page=1, login_success=1, logout=1
Rotation on auth: 0 observed, 1 not rotated, 0 unverifiable (no re-presentation in capture)
Tracked session cookies: session
Redirects: external=1, relative=1

FINDINGS (3)
[HIGH] AUTH_SESSION_NOT_ROTATED (entry 1) Session material not rotated on login
  What: The same session credential appeared before and after authentication, with no new value issued by the authentication response.
  Why: A pre-auth session identifier that survives login can be fixed by an attacker before the victim logs in (session fixation), and keeps any privileges or data bound to the old session after the user authenticates.
  Evidence: cookie 'session' fingerprint 6dd0690ab111 presented before the login and again after it with the same fingerprint
  Next step: Invalidate the pre-auth session on login (and on MFA completion / privilege change) and issue a fresh session identifier in that response.
[HIGH] SESSION_REUSED_AFTER_LOGOUT (entry 3) Session still presented after logout
  What: A session credential used before logout was presented again after the logout request and the response was a 2xx with non-login content.
  Why: If the server still accepts it, the session was never invalidated: a copied cookie keeps working after the user believes they logged out.
  Evidence: cookie 'session' (fingerprint 6dd0690ab111) was still presented in entry 4 (GET /dashboard 200) after logout
  Next step: Invalidate it server-side on logout, expire the cookie in the logout response (empty value, past Expires or Max-Age=0), and reject the old identifier afterwards.
[MEDIUM] POST_AUTH_EXTERNAL_REDIRECT (entry 1) External redirect immediately after authentication
  What: The response chain after a successful authentication leaves the application host.
  Why: A post-login redirect off-site may be legitimate (SSO, payment), but it looks like an open redirect in traffic and must be confirmed with the client. If it comes from a request parameter, anyone can choose where victims are sent.
  Evidence: authentication succeeded at entry 1 (POST /login)
  Evidence: redirect chain entries [1] lands on https://evil.example.test/phish
  Next step: Allow-list post-login redirect targets to local paths (or configured partner hosts); never reflect a redirect parameter into Location after login.

TIMELINE (# time method path status [event] session/redirect)
    0 10:00:00 GET /login 200 [login_page] set session=6dd0690a
    1 10:00:05 POST /login 302 [login_success] session=6dd0690a -> https://evil.example.test/phish (external) rotation:not_rotated
    2 10:00:06 GET /phish 200 session=6dd0690a
    3 10:05:00 POST /logout 302 [logout] session=6dd0690a -> https://app.example.test/login (relative)
    4 10:05:02 GET /dashboard 200 session=6dd0690a

Total findings: 3
```

The same capture against a healthy flow (rotation on login and on MFA,
cookie expired at logout) reports zero findings.

## How it decides

- **Events.** Whole path tokens (`login`, `signin`/`sign-in`/`sign_in`,
  `logout`, `signout`/`sign-out`, `mfa`, `otp`, `2fa`, `totp`, adjacent
  `password`+`reset`, `refresh`), the
  common token endpoints (`/oauth/token`, `/oauth2/token`, `/connect/token`,
  `/token`, and any path ending in `/token`), authorization endpoints
  (`/authorize`, `/oauth/authorize`, `/connect/authorize`), SSO callbacks
  that name their protocol or role (`/oauth/callback`, `/sso/callback`,
  `/login/callback`, `/auth/callback/<provider>`,
  `/login/oauth2/code/<provider>`), the SAML consumer
  (`/saml/acs`), a bare trailing `/auth` path, plus exact-path overrides.
  A bare `/callback` or `/payment/callback` is not classified: the path
  alone does not say SSO (use `--login-path /callback` for a callback
  endpoint your app really uses that way). A token endpoint called with a
  `refresh_token` parameter or `grant_type=refresh_token` is a refresh, not
  a fresh login. POSTs to a login path are attempts; GETs are page views.
- **Outcomes.** Failure is a 4xx/5xx (or an explicit false status key).
  Success needs evidence: a non-empty session-like cookie set by the
  response, a token-shaped key with a non-empty value anywhere in a JSON
  response body (`{"token": null}` does not count), an
  `ok`/`success`/`authenticated`-style key that is actually true, a configured
  success JSON key or status, or a redirect to a non-login path. A redirect
  to a login path on any host (including an identity provider's sign-in
  page) and a bare authorization-endpoint request are never success.
  Anything else is `unknown`, and rotation for that event is left
  unverifiable rather than guessed.
- **Rotation.** For each successful login, MFA step, SSO callback, or
  non-refresh token endpoint, the latest fingerprint presented in or before
  the auth request is compared with the fingerprint set by the auth response
  (for `Authorization` material, the token issued in its JSON body counts),
  or presented next before the following auth boundary. Equal is HIGH,
  different is counted as observed, absent is unverifiable (the capture may
  simply end, or the next step rotates it).
- **MFA gap and JWTs.** After a login success, once an MFA step is
  presented, protected 2xx responses presenting tracked material are
  collected until an MFA success, the next login/token/SSO success, or a
  logout success ends the window. JWTs in `Authorization` values and in
  token-shaped JSON response values are decoded (no signature check)
  and checked for `alg=none`, a missing `exp`, and an `exp` at or before
  the entry timestamp; findings are aggregated per token fingerprint.
- **Tracked material.** Cookies whose names are session-like (well-known
  names such as `PHPSESSID`, or whole-token matches such as `session_id`),
  cookies named via `--session-cookie`/config, unknown-name cookies that
  are sent on post-auth non-login requests after being issued by the auth
  response or presented before login (with a candidate value of at least
  8 characters), and the `Authorization` header value.
  Analytics (`_ga`), CSRF (`csrftoken`), anti-forgery
  (`.AspNetCore.Antiforgery.*`), preference (`theme`, `ui_lang`), bot
  management (`_abck`, `bm_sz`, `datadome`), and stickiness (`AWSALB`)
  cookies are never tracked by the heuristics;
  name a cookie explicitly with `--session-cookie` if your app really
  uses one of those names for its session.

## Limitations

- A HAR shows what the client sent, not what the server accepted. Reuse after
  logout proves the credential was presented; whether the server still
  honored it needs one manual replay, which this tool deliberately does not
  do.
- SPA flows that return 200 for both success and failure with no cookie,
  token key, redirect, or true-valued status key will read as `unknown`.
  Teach them with `--success-json-key` / `--success-status` (or config
  `success_json_keys` / `success_statuses`) for your app's envelope.
- An unknown-name cookie that is only ever re-issued by the auth response
  and never sent afterwards is not promoted to session material on its
  own; name it with `--session-cookie` if the capture is thin.
- Reuse after logout needs a 2xx non-login response. A capture that ends
  with the post-logout redirect to login shows the old cookie was still
  sent, not that it still worked, and is reported only through the
  cookie-clearing check.
- Login failure bodies are fingerprinted after normalization, not diffed.
  A LOW finding there means "read these two responses yourself", nothing
  more.
- The MFA gap check opens only once an MFA step is presented in the
  capture (a redirect to an MFA path, or an MFA page/step request after
  the login). A capture that serves content after the password login
  and never presents MFA at all produces no such finding; what the app
  intends to protect is not in the HAR either way.
- JWT checks decode the header and payload only. They do not verify
  signatures, so `alg=none`, a missing `exp`, or an expired `exp` in
  traffic proves the token looked that way in the capture, not that the
  server accepted it. Opaque tokens are not decoded.
- Token-like path segments are fingerprinted only when they match the
  patterns above (UUID, 32+ hex, JWT shape, 40+ mixed-case random). A
  shorter or plainer secret embedded in a path segment will still appear
  in timeline paths, so treat reports from captures with such links as
  sensitive.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests run offline against synthetic HAR fixtures whose secrets are invented
strings; one test asserts none of those strings appears in human, JSON, or
Markdown output.

## Disclaimer: legal & ethical use

loginlens is provided as is, for authorized security testing and education
only. Use it only on systems you own or have explicit permission to test,
and treat raw HAR captures as secrets: share only loginlens reports
(fingerprints), never raw captures. The author takes no responsibility for
misuse or damage resulting from its use. You are responsible for having
permission and for complying with applicable laws and regulations.

## License

MIT — see [LICENSE](LICENSE).

---

If loginlens helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/loginlens-auth-flow-analyzer

Made by [KAYAL](https://github.com/kayal-cyber)
