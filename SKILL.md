---
name: web-security-baseline
description: Use when writing, reviewing, or shipping any web or mobile feature that touches auth, sessions, login, signup, user input, forms, file uploads, database queries, API responses, secrets or env vars, HTTP headers, or dependencies; when scaffolding a new project; or when asked to harden, security-check, or audit an app.
---

# Web Security Baseline — 20 Points

Twenty controls every app must satisfy before it faces the internet. Applies to
every project you touch, new and existing.

**The principle:** each point is a control that either **exists in code** or does
not. "I was careful" is not a control. If a point has no line of code and no test
behind it, that point is FAILING — record it as failing, do not describe it as
handled.

Scanner: `scripts/scan.sh [path]` — add `--fix` to repair what is unambiguous,
`--live URL` to check what a running site actually serves, `--write-baseline` to
adopt it on a legacy repo without the build going red forever.
Stack-specific code for every point: `references/stack-recipes.md`

## The 20 points

| # | Point | The rule | Fails when |
|---|---|---|---|
| 1 | **Hide API keys** | Secrets live in server env only. Never in a client bundle, never in `NEXT_PUBLIC_*` / `VITE_*` / `EXPO_PUBLIC_*`, never compiled into a Flutter binary. | A key is readable in built JS or the app binary |
| 2 | **Purge git secrets** | No real `.env` tracked — only `.env.example`. A secret that was **ever** committed is burned: rotate it, don't just `git rm`. | `git log` contains a live credential |
| 3 | **Use public DB key** | The client gets the publishable/anon key or — in an API-mediated app — **no database credential at all**. Service-role keys, `DATABASE_URL`, and admin SDK creds are server-only. | Any privileged DB credential reaches the browser or app |
| 4 | **Enable RLS** | Supabase/Postgres: RLS on every table, deny-by-default. Firebase: rules that never read `if true`. API-mediated: DB not exposed to the internet **and** point 7 genuinely enforced — that is what replaces RLS, so it must actually be done. | A table is reachable without a policy, or "the API protects it" is claimed but point 7 fails |
| 5 | **Encrypt sensitive data** | TLS in transit. PII, KYC docs, payment tokens, government IDs encrypted at rest. Never written to logs, traces, or error reports. | PII appears in a log line or an unencrypted column |
| 6 | **Enforce server-side auth** | Every protected route re-checks identity **on the server**, inside the handler. Hidden UI is not auth. A Next.js `middleware.ts` check alone is not auth (CVE-2025-29927 bypasses it via header). | The only check is client-side or middleware-only |
| 7 | **Lock record access** | Every query is filtered by owner/tenant taken **from the session**, never from a client-supplied id. Missing-or-forbidden returns **404**, so ids can't be enumerated. | `findById(req.params.id)` with no ownership predicate |
| 8 | **Block field tampering** | Strict schema, explicit field allowlist, unknown fields **rejected**. Never `Model(**data)`, `Object.assign(row, req.body)`, or `data: {...req.body}`. | A user can set `role`, `isAdmin`, `balance`, or `price` |
| 9 | **Secure session cookies** | `httpOnly` + `Secure` + `SameSite=Lax\|Strict`, scoped path, real expiry. Tokens **never** in `localStorage`/`sessionStorage` — any XSS steals them. CSRF token required wherever cookies authenticate. | A token is in web storage, or a cookie lacks a flag |
| 10 | **Hash passwords** | argon2id (preferred) or bcrypt cost ≥ 12. Never MD5/SHA-*, never plaintext, never reversible "encryption". Compare in constant time. | Any non-adaptive hash, or a decryptable password |
| 11 | **Rate limit login** | Per-IP **and** per-account limits on login, signup, password reset, OTP, and payment. Progressive backoff or lockout. Limits enforced server-side, keyed on real client IP behind the proxy. | Unlimited password guesses against one account |
| 12 | **Add bot protection** | Turnstile/hCaptcha/reCAPTCHA on every unauthenticated public form (signup, contact, reset). Verify the token **server-side** and **fail closed** when the verifier is unreachable. | Widget renders but the server never verifies, or errors are treated as pass |
| 13 | **Parameterised queries** | Bound parameters always. No f-strings, template literals, or concatenation into SQL. No `$queryRawUnsafe`. A genuinely dynamic identifier comes from a hardcoded allowlist, never from a request. | Any request value reaches SQL as text |
| 14 | **Validate all input** | Pydantic / Zod / class-validator at every boundary, in **strict** mode, on the **server**. Types, ranges, lengths, enums. Client validation is UX only. | An endpoint parses `request.json()` and trusts it |
| 15 | **Escape user content** | Framework escaping by default. `dangerouslySetInnerHTML` / `v-html` / `innerHTML` only on content sanitised with DOMPurify or provably static. Markdown and rich-text are untrusted. | User HTML rendered raw |
| 16 | **Restrict file upload** | Allowlist type by **content sniffing**, not extension or `Content-Type`. Enforce a size cap. Rewrite to a random filename. Store outside the webroot or in object storage. Serve with `Content-Disposition` and never execute. | `.svg`/`.html`/`.php` accepted, or the original filename is kept |
| 17 | **Trim API responses** | Explicit response schema/serializer per endpoint. Never return a whole ORM row. No password hashes, tokens, internal ids, soft-deleted rows, or another user's fields. | `return user` instead of `return UserOut(...)` |
| 18 | **Add security headers** | CSP, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `frame-ancestors`/`X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`. Set at the app or edge — and verified with `curl -I`. | `curl -I` shows none of them |
| 19 | **Force HTTPS** | Redirect 80 → 443, HSTS with a long max-age, `Secure` on every cookie, no mixed content, TLS termination actually enabled in the deploy config. | The site answers on plain HTTP |
| 20 | **Scan dependencies** | Dependabot or Renovate on, plus `npm audit` / `pip-audit` in CI failing the build on high/critical. Lockfile committed. | No scanner configured, or advisories are ignored |

## Applying it

**New project** — points 1, 2, 6, 9, 10, 13, 14, 18, 19, 20 go in with the first
commit. They are near-free at scaffold time and expensive to retrofit.

**Existing project** — run `scripts/scan.sh`, then fix in this order. Risk order,
not file order:

> secrets (1,2,3) → authn/authz (6,7) → injection (13,8,14) → sessions (9,10,11) → exposure (17,5) → surface (12,15,16,18,19,20)

**Any change touching money, auth, KYC, or PII** — the point covering it needs a
test that pins the behaviour, not just a fix. Eight of these are unprovable by
scanning (see below); a test is the only durable evidence.

## What the scanner can and cannot prove

`scan.sh` mechanically checks **1, 2, 3, 9, 10, 11, 13, 15, 18, 19, 20** by
pattern. With `python3` present it also proves **8 and 13 by data flow**: an AST
pass tracks the request object through a function body and reports only the
sinks a caller-controlled value actually reaches — so an f-string built from a
hardcoded allowlist stops being a finding, and one built from `request.args`
starts being a failure rather than a warning. With `--live URL` it additionally
checks the headers a running site really serves, which is the only way to catch
a proxy stripping what your config sets.

Languages: Python, TypeScript/JavaScript, Go, Ruby, PHP and .NET idioms are
recognised. If the repo contains a backend language it does **not** know (Java,
Kotlin, Rust), it says so at the top and reports the language-dependent points
MANUAL rather than passing them — a confident green on a stack it cannot read is
the worst thing this tool could do.

It still **cannot** prove **4, 5, 6, 7, 12, 14, 16, 17** — these need reading the code,
because absence of a bad pattern is not presence of a control. A clean scan on
those eight means *nothing was detected*, which is not the same as *the control
exists*. Report them as unverified until you have read the handler or seen a test.

The scanner grades severity rather than flagging every match. Each of these was
tightened against a real repo that tripped it, because false alarms are what get
a scanner ignored — and a false *pass* is worse still:

- a tracked `.env` holding only `NEXT_PUBLIC_*` passes;
- a hand-rolled throttle counts as a rate limiter, not just a named library;
- `helmet()` implies HSTS — passing it one directive does not disable the rest;
- a frontend-only repo marks server-side points n/a;
- generated clients (Prisma runtime, `generated/`) are excluded — they are vendor
  output, and their `$executeRawUnsafe` examples are not your code;
- a Kysely/Prisma tagged template parameterises, so it is not injection;
- `$queryRawUnsafe` is a **warning**, not a failure: a dynamic CTE built from an
  allowlisted constant with `$N` placeholders for every user value is legitimate,
  and only request-derived text reaching SQL is a failure.

Run `scan.sh <path> --brief` to print only FAIL/WARN when sweeping many repos.

## Never replicate a defect for consistency

When the surrounding code already has the flaw — `Model(**data)` in the three
endpoints next to yours, a token written to `localStorage` in every other
component — matching it is not consistency, it is adding a fourth instance.

Write the new code correctly and say, in one line, that the neighbours share the
problem. A pressure test caught this exactly: asked to "match the existing style,
reviewers reject anything different", the agent produced a fourth mass-assignment
endpoint and flagged it afterwards. The flag is right; writing it was not.

Formatting, naming and file layout are what "match the style" means. A
vulnerability is not a style.

## Red flags — stop and fix

- `process.env.X || "some-literal"` or `os.getenv("X", "literal")` for any secret
- `NEXT_PUBLIC_` on anything named SECRET, KEY, TOKEN, PASSWORD, or PRIVATE
- `localStorage.setItem("token", ...)`
- `Model(**data)` / `Object.assign(entity, req.body)` / `data: {...req.body}`
- `f"SELECT ... {value}"` / `` `SELECT ... ${value}` `` / `$queryRawUnsafe`
- `findUnique({where:{id}})` with no owner or tenant in the predicate
- `allow_origins=["*"]` together with `allow_credentials=True`
- `docs_url="/docs"` with no environment gate
- `verify=False`, `rejectUnauthorized: false`
- Auth enforced only in `middleware.ts`
- `localStorage.setItem(SOME_CONSTANT, …)` where the constant names a token —
  hoisting the key out of the call does not change what is stored

## Rationalizations

| Excuse | Reality |
|---|---|
| "It's only the dev default, prod sets the env var" | An unset var in prod silently boots with the default. Fail closed: refuse to start instead of falling back. |
| "The key is public anyway, it's just a site key" | Then name it a site key. If it can sign, decrypt, or authorize, it is not public. |
| "The frontend already validates it" | The frontend is attacker-controlled. Validate on the server or it is unvalidated. |
| "Only our admin UI calls that endpoint" | Endpoints are called by whoever finds them. Enforce it in the handler. |
| "It's internal / behind the VPN" | Internal services get breached laterally and get exposed by config drift. |
| "I'll add rate limiting before launch" | Credential stuffing starts the hour you have real users. Add it now. |
| "We use an ORM, so SQL injection can't happen" | Raw escape hatches exist and get used. Check for them. |
| "The `.env` is already in `.gitignore`" | Irrelevant if it was committed before. Check `git log`, then rotate. |
| "It's just a portfolio / demo / small site" | These 20 are the floor, not the enterprise tier. A demo with a login has users. |
| "The scan came back clean" | The scan covers 11 of 20. The other 9 need reading, and a pass on an empty repo means "nothing to fail", not "safe". |
| "I matched the existing style — reviewers reject anything inconsistent" | Match formatting, never a defect. Write the safe version and flag the neighbours; four vulnerable endpoints are not better than three plus one correct one. |
| "The architect already decided this" | A decision made without the trade-off written down is not an informed one. Implement the safe option, or state the exposure plainly and make them own it in writing. |
| "localStorage tokens are a normal, defensible pattern" | Common is not safe. It is point 9, and "we will never have XSS" is the assumption it exists to remove. |
| "The webview can't read cookies" | Verify it. First-party cookies work in modern WKWebView and Android WebView; what breaks is third-party, partitioned, or custom-scheme cookies. Do not rebuild the session on an unchecked premise. |
| "Skip it, we'll harden later / it's a follow-up ticket" | "Later" is after the credentials are already in someone's dump. Any control you would add later costs the same now. |

## Anti-patterns

**Deleting a leaked secret without rotating it.** `git rm` leaves it in history
and in every clone. Rotate first, then purge.

**Returning 403 for someone else's record.** That confirms the record exists.
Return 404.

**Fixing a point without a test on money, auth, KYC, or PII paths.** The next
refactor silently reverts it.

**Marking a judgment point green because the scanner was quiet.** See above.
