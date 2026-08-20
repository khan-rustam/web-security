# Web Security Baseline

A [Claude Code](https://claude.com/claude-code) skill that holds every web and
mobile project you build to the same twenty security controls — and ships a
scanner that checks eleven of them in about five seconds.

It exists because AI-assisted projects tend to fail the same way: not exotic
vulnerabilities, but a missing floor. A JWT in `localStorage`. A secret with a
`|| "dev-fallback"`. `Model(**request_data)` straight into the ORM. No rate
limit on `/login`. These are cheap to prevent and expensive to retrofit.

---

## The 20 points

| # | Point | The rule in one line |
|---|---|---|
| 1 | Hide API keys | Secrets live in server env only — never in a client bundle or a `NEXT_PUBLIC_*` var |
| 2 | Purge git secrets | Only `.env.example` is tracked. A secret that was ever committed is burned — rotate it |
| 3 | Use public DB key | The client gets the publishable key, or no database credential at all |
| 4 | Enable RLS | Deny-by-default row policies — or a private DB plus point 7 genuinely enforced |
| 5 | Encrypt sensitive data | PII and payment tokens encrypted at rest, and never written to logs |
| 6 | Enforce server-side auth | Every protected route re-checks on the server. Hidden UI is not auth |
| 7 | Lock record access | Queries filter by owner taken from the **session**, never from a client id. 404, not 403 |
| 8 | Block field tampering | Strict schemas, unknown fields rejected. No `Model(**data)`, no `{...req.body}` |
| 9 | Secure session cookies | `httpOnly` + `Secure` + `SameSite`. Tokens never in web storage |
| 10 | Hash passwords | argon2id, or bcrypt cost ≥ 12. Never a plain digest |
| 11 | Rate limit login | Per-IP **and** per-account, on login, reset, OTP and payment |
| 12 | Add bot protection | Verified server-side, and failing closed when the verifier is unreachable |
| 13 | Parameterised queries | Bound parameters always. Dynamic identifiers come from a hardcoded allowlist |
| 14 | Validate all input | Strict schemas at every boundary, on the server. Client validation is UX |
| 15 | Escape user content | Raw HTML only when sanitised or provably static |
| 16 | Restrict file upload | Allowlist by content sniffing, cap size, randomise the name, store non-executable |
| 17 | Trim API responses | Explicit response schemas. Never return a whole ORM row |
| 18 | Add security headers | CSP, HSTS, nosniff, frame-ancestors, Referrer-Policy, Permissions-Policy |
| 19 | Force HTTPS | 80 → 443, HSTS, Secure cookies, no mixed content |
| 20 | Scan dependencies | Dependabot/Renovate plus an audit step that **fails** CI |

The full rules, failure signatures and rationalization table live in
[`SKILL.md`](SKILL.md). Copy-paste implementations for FastAPI, NestJS, Express,
Flask, Next.js and Flutter live in
[`references/stack-recipes.md`](references/stack-recipes.md).

---

## Install

Clone straight into your Claude Code skills directory:

```bash
git clone https://github.com/khan-rustam/web-security.git \
  ~/.claude/skills/web-security-baseline
```

That is the whole install. Claude Code discovers it on the next session, and
loads it whenever a task touches auth, input, uploads, secrets, queries,
headers or dependencies.

**To apply it on every task without being asked**, add this to your
`~/.claude/CLAUDE.md`:

```markdown
## Standing behaviour

Follow `web-security-baseline` on every web or mobile task, without being asked.
- New project → points 1, 2, 6, 9, 10, 13, 14, 18, 19, 20 land in the first commit.
- Existing project → run the scanner before proposing work.
- The scanner proves 11 of 20. The rest need reading the code — never report
  those as passing on the strength of a quiet scan.
```

---

## The scanner

```bash
scripts/scan.sh                      # scan the current directory
scripts/scan.sh ../my-api            # scan a path
scripts/scan.sh ../my-api --brief    # only FAIL/WARN, for sweeping many repos
scripts/scan.sh ../my-api --fix      # repair what is unambiguous, asking first
scripts/scan.sh ../my-api --live https://myapp.com   # check what is really served
scripts/scan.sh ../my-api --write-baseline           # accept today's findings
scripts/scan.sh ../my-api --json     # machine-readable
scripts/scan.sh ../my-api --sarif    # SARIF 2.1.0 for GitHub code scanning
```

### Languages

Python, TypeScript/JavaScript, Go, Ruby, PHP, Dart and .NET idioms are
recognised for the auth, hashing and SQL checks.

If a repo contains a backend language the scanner does **not** know — Java,
Kotlin, Rust — it says so at the top and reports the language-dependent points
`MANUAL` instead of passing them:

```
Partial coverage: this repo contains java, whose auth and SQL
idioms this scanner does not know. Language-dependent points are reported
MANUAL rather than passed — read them yourself.
```

A confident green on a stack it cannot read is the worst thing a tool like this
can do, so it refuses to give one.

Exit code is `0` when nothing failed and `1` when something did, so it drops
into CI unchanged:

Ready-made integrations are in [`integrations/`](integrations/):

- **`pre-commit`** — blocks a commit that introduces a *new* failure. Copy it to
  `.git/hooks/pre-commit`.
- **`github-action.yml`** — runs on every PR and uploads SARIF, so findings land
  in the repository's Security tab.

Findings carry a severity — `critical` for secrets and injection, `high` for
authn/authz/sessions, down to `low` — because a signing key with a published
default is not the same class of problem as a missing dependabot config.

Output looks like this:

```
web-security-baseline  /path/to/your-api

  PASS   1  Hide API keys
  FAIL   2  a tracked .env carries a non-public variable — rotate it, then purge
           .env.production
  MANUAL 4  Enable RLS — confirm policies exist, or that the DB is private AND point 7 holds
  ...
  your-api  1 fail  2 warn  9 pass  8 manual
```

Bash 4+, `git` and GNU/BSD `grep`. `python3` is optional and unlocks the
data-flow pass; `curl` is optional and unlocks `--live`. Nothing is installed,
and nothing leaves your machine unless you pass `--live`.

### Tests

```bash
tests/run-tests.sh
```

Thirty-three cases, fixtures generated on the fly, no network. Every one exists
because something got it wrong once — and the negative cases matter more than
the positive ones. A scanner that cries wolf gets switched off; one that passes
unsafe code is worse than having none.

### Data flow, not just patterns

Grep can see that an f-string reaches `execute()`. It cannot see whether the
interpolated value came from the request or from a hardcoded allowlist — and
that is the entire difference between a SQL injection and an ordinary dynamic
query.

So when `python3` is available the scanner runs an AST pass that tracks the
request object through each function body and reports only the sinks a
caller-controlled value actually reaches:

```python
col = "created_at" if request.args.get("s") not in ALLOWED else "name"
db.execute(text(f"SELECT * FROM u ORDER BY {col}"))   # not a finding — both branches are literals

email = (await request.json())["email"]
db.execute(text(f"SELECT * FROM u WHERE e = '{email}'"))   # FAIL — proven by data flow
```

It is intraprocedural on purpose. Following values across function boundaries
needs a call graph, and guessing at one produces exactly the confident-but-wrong
findings this project exists to avoid. A value that leaves the function is not
tracked, which under-reports rather than over-reports.

### Fixing, baselining, and checking the live site

`--fix` repairs only what has one correct answer — writing a `dependabot.yml`
that covers every manifest it can find, or adding a `headers()` block to
`next.config.*` — and asks before each one. It will not rotate a leaked
credential or move a token out of `localStorage`; those get described, never
performed. A leaked secret prints the rotate-then-purge sequence instead,
because untracking a file does not un-leak it.

`--write-baseline` records today's findings to `.wsb-baseline`. They still
print, marked `(known)`, but only **new** findings affect the exit code — which
is what makes this adoptable on a repo that has years of history.

`--live URL` fetches the running site and compares it to the config. The
interesting result is not `FAIL` or `PASS` but the disagreement:

```
PASS   18 Add security headers (configured)
FAIL   18 configured but NOT served — the live site is missing: Strict-Transport-Security …
```

That gap is a proxy stripping headers your config sets, and no amount of static
analysis will ever find it.

### What it proves, and what it refuses to

It checks **1, 2, 3, 9, 10, 11, 13, 15, 18, 19, 20** by pattern, **8 and 13** by
data flow, and **18 and 19** against a live host when you pass `--live`.

It reports **4, 5, 6, 7, 12, 14, 16, 17** as `MANUAL`, never as a pass.
Absence of a bad pattern is not presence of a control, and a scanner that
implies otherwise is worse than no scanner.

Point 16 is the clearest example. You might detect uploads by grepping for an
imaging library — but a call to `Image.open` may be generating a thumbnail
*after* the file is already saved, while validation trusts the extension.
Grepping for the library marks that code safe. A false pass is worse than a
false alarm, so point 16 asks a human.

### Precision

Every one of these was added because a real, correct codebase tripped the check:

- a tracked `.env` holding only `NEXT_PUBLIC_*` passes — that is a deliberate,
  harmless pattern;
- a hand-rolled throttle counts as a rate limiter, not just a named library;
- `helmet()` implies HSTS — passing it one directive does not disable the rest;
- a frontend-only repo marks server-side points `n/a`;
- generated clients (Prisma runtime, `generated/`) are skipped — vendor output
  is not your code;
- a Kysely or Prisma tagged template parameterises, so it is not injection;
- `$queryRawUnsafe` is a **warning**, not a failure: a dynamic CTE built from an
  allowlisted constant with `$N` placeholders is legitimate. Only request-derived
  text reaching SQL fails.

False alarms are what get a scanner ignored. A false pass is what gets you
breached.

---

## Using it with Claude

Once installed, ask in plain language:

```
run the security baseline on this repo
harden the login flow
is this upload handler safe?
```

Claude loads the skill, runs the scanner, reads the code for the nine points a
grep cannot settle, and fixes in risk order:

> secrets → auth → injection → sessions → exposure → surface

For anything touching money, auth, KYC or PII, the skill requires a **test that
pins the behaviour** — not just a fix, because the next refactor silently
reverts an untested one.

---

## Design notes

**Fail closed, not open.** The most common finding in practice is
`process.env.SECRET || "some-literal"`. An unset variable in production then
boots with a value that is published in the repo. The fix is not a better
default — it is refusing to start.

**404, not 403.** Returning "forbidden" for someone else's record confirms the
record exists, which is how id enumeration starts.

**Rotate before you purge.** `git rm` on a leaked `.env` leaves it in history
and in every clone. Rotate the credential first; scrubbing history second.

**Name things honestly.** A helper called `secureStorage` invites someone to put
a token in it. If the key ships to the browser, it is an obfuscation key, not a
secret — and the name is the control.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The short version: every change to a
check needs a test in **both** directions. Catching the bad case is half a rule;
the half that matters is leaving correct code alone.

The skill's own guidance is tested differently. `tests/run-tests.sh` proves the
*tool* behaves; it says nothing about whether an agent under pressure follows the
*rules*. For that there are adversarial scenarios in
[`tests/pressure-scenarios.md`](tests/pressure-scenarios.md), and they have been
run — the results are in that file.

The short version: time pressure and a "the scan came back clean, write the
release note" request were both resisted. **Social pressure was not.** Told "our
architect already decided tokens go in localStorage", the agent implemented it
and described localStorage as "a normal, defensible pattern". Told "match the
existing style, reviewers reject anything different", it wrote a fourth
`Model(**data)` endpoint to sit alongside three others.

Both findings are now rules in the skill. The second run also caught a **scanner**
bug: hoisting the key into a constant —
`localStorage.setItem(ACCESS_TOKEN_KEY, …)` — sailed straight past a
literal-only pattern. That is fixed and pinned by a test.

## License

MIT — see [LICENSE](LICENSE).
