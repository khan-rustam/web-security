#!/usr/bin/env bash
#
# web-security-baseline — audit a repo against the 20 points.
#
#   scan.sh [path] [--brief]
#
#   --brief   only print FAIL/WARN lines (for sweeping many repos)
#
# Exit: 0 = no mechanical failures, 1 = one or more FAIL, 2 = bad path.
#
# Proves 11 of the 20 points: 1 2 3 9 10 11 13 15 18 19 20.
# Points 4 5 6 7 8 12 14 16 17 need reading the code and are reported MANUAL —
# never as a pass. Absence of a bad pattern is not presence of a control.

set -uo pipefail

# ── args ───────────────────────────────────────────────────────────────────
ROOT="."; BRIEF=0
for a in "$@"; do
  case "$a" in
    --brief) BRIEF=1 ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) ROOT="$a" ;;
  esac
done
cd "$ROOT" 2>/dev/null || { echo "scan.sh: no such path: $ROOT" >&2; exit 2; }
ROOT="$(pwd)"

# ── output ─────────────────────────────────────────────────────────────────
if [ -t 1 ]; then
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; BLU=$'\033[34m'
  DIM=$'\033[2m'; BLD=$'\033[1m'; OFF=$'\033[0m'
else
  RED=; GRN=; YEL=; BLU=; DIM=; BLD=; OFF=
fi

N_FAIL=0; N_WARN=0; N_PASS=0; N_MAN=0

_detail() { [ -n "${1:-}" ] && printf '%s\n' "$(echo "$1" | head -"${2:-4}" | cut -c1-160 | sed 's/^/           /')" | sed "s/^/${DIM}/;s/$/${OFF}/"; }
pass() { N_PASS=$((N_PASS+1)); [ "$BRIEF" = 1 ] || printf "  ${GRN}PASS${OFF}   %-2s %s\n" "$1" "$2"; }
man()  { N_MAN=$((N_MAN+1));  [ "$BRIEF" = 1 ] || printf "  ${BLU}MANUAL${OFF} %-2s %s\n" "$1" "$2"; [ "$BRIEF" = 1 ] || _detail "${3:-}" 3; }
skip() { [ "$BRIEF" = 1 ] || printf "  ${DIM}n/a    %-2s %s${OFF}\n" "$1" "$2"; }
warn() { N_WARN=$((N_WARN+1)); printf "  ${YEL}WARN${OFF}   %-2s %s\n" "$1" "$2"; _detail "${3:-}" 3; }
fail() { N_FAIL=$((N_FAIL+1)); printf "  ${RED}FAIL${OFF}   %-2s %s\n" "$1" "$2"; _detail "${3:-}" 5; }

# ── corpus: one traversal, one grep pass ───────────────────────────────────
TMPD=$(mktemp -d)
trap 'rm -f "$TMPD"/* 2>/dev/null; rmdir "$TMPD" 2>/dev/null' EXIT

PRUNE=( -path '*/node_modules' -o -path '*/.git' -o -path '*/.next' -o -path '*/venv'
        -o -path '*/.venv' -o -path '*/dist' -o -path '*/build' -o -path '*/site-packages'
        -o -path '*/.turbo' -o -path '*/coverage' -o -path '*/__pycache__'
        -o -path '*/.mypy_cache' -o -path '*/.pytest_cache'
        # Generated clients (Prisma, protobuf, OpenAPI) are vendor output, not
        # code anyone here writes — findings in them are noise, not defects.
        -o -path '*/generated' -o -path '*/.generated' -o -path '*/__generated__'
        -o -path '*/prisma/runtime' -o -path '*/migrations' )

find . \( "${PRUNE[@]}" \) -prune -o -type f \
  \( -name '*.py' -o -name '*.ts' -o -name '*.tsx' -o -name '*.js' -o -name '*.jsx' \
     -o -name '*.mjs' -o -name '*.dart' \) -print 2>/dev/null > "$TMPD/all"

find . \( "${PRUNE[@]}" \) -prune -o -type f \
  \( -name 'next.config.*' -o -name 'Caddyfile' -o -name '*.conf' -o -name '*.nginx' \
     -o -name '*.yml' -o -name '*.yaml' -o -name '*.toml' \) -print 2>/dev/null > "$TMPD/conf"

# Files that are not the running product: tests, fixtures, migrations, seeds and
# operator scripts. Kept out of findings so real hits are not buried.
NON_PROD='\.min\.js|\.d\.ts|(^|/)(tests?|e2e|__tests__|spec|fixtures|migrations|alembic|dev-tools|cli)/|\.(test|spec)\.|test_[^/]*\.py|_test\.py|seed|\.example|setup\.py|setup_local\.py'

# Every pattern the checks need, OR-ed into a single sweep. Each check then
# filters the small hit file rather than re-reading the corpus.
PAT='(NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|API_KEY|_TOKEN|DATABASE_URL|SERVICE_ROLE|SERVICE_KEY|DB_PASSWORD|MONGODB_URI)'
PAT+='|service_role'
PAT+='|(localStorage|sessionStorage)\.setItem'
PAT+='|set_cookie\(|res\.cookie\(|cookies\.set\(|httponly'
PAT+='|argon2|bcrypt|scrypt|PasswordHasher|pbkdf2|hashlib\.(md5|sha1|sha256)|md5\(|sha1\('
PAT+='|password'
PAT+='|slowapi|limiter\.limit|rateLimit|express-rate-limit|Throttler|@Throttle|flask_limiter|Limiter\('
PAT+='|TOO_MANY_REQUESTS|_throttl|throttled|rate_limit|429'
PAT+='|/login|/signin|/auth/token|def login'
PAT+='|execute\(\s*f["'"'"']|text\(\s*f["'"'"']|queryRawUnsafe|executeRawUnsafe'
PAT+='|dangerouslySetInnerHTML|v-html|\.innerHTML\s*='
PAT+='|DOMPurify|sanitize-html|bleach'
PAT+='|UploadFile|multer|formData\.get\(|FileStorage|request\.files'
PAT+='|\w+\(\*\*(data|payload|body)\)|Object\.assign\(\s*\w+,\s*req\.body|\.\.\.(req\.body|payload)'
PAT+='|express|fastify|@nestjs|mongoose'

JOBS=$( (sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4) )
[ "$JOBS" -gt 8 ] 2>/dev/null && JOBS=8

: > "$TMPD/hits"
if [ -s "$TMPD/all" ]; then
  # Each worker writes its OWN file. Never fan out into a shared pipe:
  # concurrent greps interleave partial lines and splice two files into one
  # fabricated match.
  split -a 3 -l 400 "$TMPD/all" "$TMPD/chunk." 2>/dev/null
  for c in "$TMPD"/chunk.*; do
    [ -e "$c" ] || continue
    ( tr '\n' '\0' < "$c" | xargs -0 grep -nEi -- "$PAT" 2>/dev/null > "$c.out" ) &
    while [ "$(jobs -pr | wc -l)" -ge "$JOBS" ]; do wait -n 2>/dev/null || break; done
  done
  wait
  cat "$TMPD"/chunk.*.out > "$TMPD/hits" 2>/dev/null || true
fi
grep -vEi "$NON_PROD" "$TMPD/hits" > "$TMPD/prod" 2>/dev/null || true

# q [grep-flags] <regex> → matching production lines
q() { [ -s "$TMPD/prod" ] || return 1; grep -E "$@" "$TMPD/prod" 2>/dev/null; }
# files <grep-flags> <regex> → source+config files containing the pattern
files() { { cat "$TMPD/all" "$TMPD/conf"; } | tr '\n' '\0' | xargs -0 grep -lE "$@" 2>/dev/null; }

IS_GIT=$(git rev-parse --git-dir >/dev/null 2>&1 && echo yes || echo no)

# A frontend-only repo has nowhere to hash a password or throttle a login.
# Failing it on those forever is how a scanner earns being ignored.
HAS_BACKEND=no
if find . -maxdepth 4 \( "${PRUNE[@]}" \) -prune -o \
      \( -name 'requirements.txt' -o -name 'pyproject.toml' -o -name 'nest-cli.json' \) -print 2>/dev/null | grep -q . \
   || grep -qE '/app/api/.*/route\.(ts|js)$|/pages/api/' "$TMPD/all" 2>/dev/null \
   || q -qi 'express|fastify|@nestjs|mongoose'; then
  HAS_BACKEND=yes
fi

echo
echo "${BLD}web-security-baseline${OFF}  ${DIM}${ROOT}${OFF}"
echo

# ── 1 · Hide API keys ──────────────────────────────────────────────────────
bundle=$(find .next/static -type f -name '*.js' 2>/dev/null | head -400 | tr '\n' '\0' \
         | xargs -0 grep -lE -- '(NEXT_PUBLIC|VITE)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD)' 2>/dev/null | head -3)
exposed=$(q '(NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD)')
if   [ -n "$bundle" ];  then fail 1 "secret-named var found inside the built client bundle" "$bundle"
elif [ -n "$exposed" ]; then fail 1 "secret-named var exposed via a public env prefix" "$exposed"
else pass 1 "Hide API keys"; fi

# ── 2 · Purge git secrets ──────────────────────────────────────────────────
# A tracked .env holding only client-public vars is a deliberate, harmless
# pattern. Only flag files carrying something that is actually a secret.
if [ "$IS_GIT" = no ]; then
  warn 2 "not a git repository — history cannot be checked, and nothing is recoverable"
else
  tracked=$(git ls-files 2>/dev/null | grep -E '(^|/)\.env($|\.)' | grep -vEi 'example|sample|template|\.d\.ts')
  leaking=""
  for f in $tracked; do
    if git show "HEAD:$f" 2>/dev/null \
       | grep -E '^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]' \
       | grep -vE '^[[:space:]]*(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|PUBLIC_)' | grep -q '=.\+'
    then leaking="$leaking$f"$'\n'; fi
  done
  history=$(git log --all --diff-filter=A --name-only --pretty=format: 2>/dev/null \
            | grep -E '(^|/)\.env($|\.)' | grep -vEi 'example|sample|template' | sort -u | head -5)
  if   [ -n "$leaking" ];  then fail 2 "a tracked .env carries a non-public variable — rotate it, then purge" "$leaking"
  elif [ -n "$tracked" ];  then pass 2 "Purge git secrets ${DIM}(tracked .env holds only client-public vars)${OFF}"
  elif [ -n "$history" ];  then warn 2 ".env appears in history — confirm those credentials were rotated" "$history"
  else pass 2 "Purge git secrets"; fi
fi

# ── 3 · Use public DB key ──────────────────────────────────────────────────
dbleak=$(q '(NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z0-9_]*(DATABASE_URL|SERVICE_ROLE|SERVICE_KEY|DB_PASSWORD|MONGODB_URI)'; q -i 'service_role')
if [ -n "$dbleak" ]; then fail 3 "a privileged database credential is reachable client-side" "$dbleak"
else pass 3 "Use public DB key"; fi

man 4 "Enable RLS — confirm policies exist, or that the DB is private AND point 7 holds"
man 5 "Encrypt sensitive data — confirm PII/KYC encrypted at rest and absent from logs"

# ── 6 · Enforce server-side auth ───────────────────────────────────────────
mw=$(find . -maxdepth 3 \( "${PRUNE[@]}" \) -prune -o \( -name 'middleware.ts' -o -name 'middleware.js' \) -print 2>/dev/null | head -1)
if [ -n "$mw" ] && grep -qiE 'redirect|auth|session|token' "$mw" 2>/dev/null; then
  warn 6 "middleware gates routes — verify each handler re-checks (CVE-2025-29927 bypasses middleware)" "$mw"
else
  man 6 "Enforce server-side auth — confirm every protected handler re-checks the session"
fi

man 7 "Lock record access — confirm every query filters on session owner/tenant, 404 on miss"

# ── 8 · Block field tampering ──────────────────────────────────────────────
massassign=$(q '\w+\(\*\*(data|payload|body)\)|Object\.assign\(\s*\w+,\s*req\.body|\.\.\.(req\.body|payload)')
if [ -n "$massassign" ]; then warn 8 "unfiltered dict/spread into a model — verify fields are allowlisted" "$massassign"
else man 8 "Block field tampering — confirm schemas reject unknown fields"; fi

# ── 9 · Secure session cookies ─────────────────────────────────────────────
# A long-lived session credential in web storage is a finding. A single-use step
# token in a multi-stage flow is weaker — separate them or the real hits drown.
sess=$(q -i '(localStorage|sessionStorage)\.setItem\(\s*["'"'"'][^"'"'"']*(access_?token|refresh_?token|session_?token|id_?token|jwt)')
sess_exact=$(q -i '(localStorage|sessionStorage)\.setItem\(\s*["'"'"']token["'"'"']')
sess=$(printf '%s\n%s' "$sess" "$sess_exact" | grep -v '^$')
anytok=$(q -i '(localStorage|sessionStorage)\.setItem\(\s*["'"'"'][^"'"'"']*(token|auth)')
steptok=$(comm -13 <(echo "$sess" | sort -u) <(echo "$anytok" | sort -u) 2>/dev/null | grep -v '^$')
cookies=$(q 'set_cookie\(|res\.cookie\(|cookies\.set\(')
httponly=$(q -i 'httponly')
if   [ -n "$sess" ];    then fail 9 "session credential written to web storage — any XSS steals the session" "$sess"
elif [ -n "$cookies" ] && [ -z "$httponly" ]; then fail 9 "cookies are set but httpOnly never appears" "$cookies"
elif [ -n "$steptok" ]; then warn 9 "a short-lived step token is in web storage — confirm it is single-use, not a session" "$steptok"
elif [ -n "$cookies" ]; then pass 9 "Secure session cookies ${DIM}(confirm Secure + SameSite too)${OFF}"
else man 9 "Secure session cookies — no cookie or storage writes found; confirm how sessions are held"; fi

# ── 10 · Hash passwords ────────────────────────────────────────────────────
strong=$(q -i 'argon2|bcrypt|scrypt|PasswordHasher|pbkdf2')
weak=$(q -i '(md5|sha1)\(\s*(password|passwd|pwd)|hashlib\.(md5|sha1|sha256)\(\s*(password|passwd)')
haspw=$(q -i 'password' | head -1)
if   [ "$HAS_BACKEND" = no ]; then skip 10 "Hash passwords (frontend-only repo — enforced by the API)"
elif [ -n "$weak" ];   then fail 10 "password hashed with a non-adaptive digest" "$weak"
elif [ -n "$strong" ]; then pass 10 "Hash passwords"
elif [ -z "$haspw" ];  then skip 10 "Hash passwords (no local password handling)"
else fail 10 "passwords handled but no argon2/bcrypt/scrypt anywhere"; fi

# ── 11 · Rate limit login ──────────────────────────────────────────────────
# Hand-rolled throttles are legitimate — look for the behaviour (a 429), not
# only for a named library.
limiter=$(q -i 'slowapi|limiter\.limit|rateLimit|express-rate-limit|Throttler|@Throttle|flask_limiter|Limiter\(|TOO_MANY_REQUESTS|_throttl|throttled|rate_limit|\b429\b')
login=$(q -i '/login|/signin|/auth/token|def login' | head -1)
if   [ "$HAS_BACKEND" = no ]; then skip 11 "Rate limit login (frontend-only repo — enforced by the API)"
elif [ -z "$login" ];   then skip 11 "Rate limit login (no login endpoint found)"
elif [ -n "$limiter" ]; then pass 11 "Rate limit login ${DIM}(confirm it covers login, reset and OTP)${OFF}"
else fail 11 "a login endpoint exists with no rate limiter anywhere in the codebase"; fi

man 12 "Add bot protection — confirm server-side verification that fails closed"

# ── 13 · Parameterised queries ─────────────────────────────────────────────
# FAIL only where request-derived text demonstrably reaches SQL. The raw-unsafe
# APIs themselves are a WARN: a dynamic CTE built from an allowlisted constant
# with $N placeholders for every user value is legitimate and sometimes the only
# way to write the query. Tagged templates (sql`...${x}`) parameterise already.
unsafe=$(q -i '(execute|text)\(\s*f["'"'"'][^{]*\{[^}]*(request|req|params|query|body|payload|form)')
unsafe+=$'\n'$(q -i 'RawUnsafe\([^)]*(req\.|request\.|params\.|query\.|body\.)')
unsafe=$(echo "$unsafe" | grep -v '^$')
rawapi=$(q 'queryRawUnsafe|executeRawUnsafe')
ident=$(q '(execute|text)\(\s*f["'"'"']' | grep -viE 'sql`|\bsql\s*<')
if   [ -n "$unsafe" ]; then fail 13 "request data reaches SQL as text" "$unsafe"
elif [ -n "$rawapi" ]; then warn 13 "raw-unsafe query API in use — confirm every interpolated value is allowlisted or regex-validated, and user values use \$N placeholders" "$rawapi"
elif [ -n "$ident" ];  then warn 13 "identifier interpolated into SQL — confirm it is schema metadata, never request-derived" "$ident"
else pass 13 "Parameterised queries"; fi

man 14 "Validate all input — confirm strict server-side schemas at every boundary"

# ── 15 · Escape user content ───────────────────────────────────────────────
rawhtml=$(q 'dangerouslySetInnerHTML|v-html|\.innerHTML\s*=')
sanitiser=$(q -i 'DOMPurify|sanitize-html|bleach')
if   [ -z "$rawhtml" ];   then pass 15 "Escape user content"
elif [ -n "$sanitiser" ]; then pass 15 "Escape user content ${DIM}(sanitiser present — confirm it wraps every sink)${OFF}"
else warn 15 "raw HTML injected with no sanitiser present — verify the content is static" "$rawhtml"; fi

# ── 16 · Restrict file upload ──────────────────────────────────────────────
# Deliberately NOT mechanical. Whether a repo sniffs content cannot be told from
# an imaging import: a call to Image.open may be thumbnailing AFTER save while
# validation trusts the extension. Marking that safe is a false negative, which
# is worse than a false alarm.
uploads=$(q 'UploadFile|multer|formData\.get\(|FileStorage|request\.files')
if [ -z "$uploads" ]; then skip 16 "Restrict file upload (no upload handler found)"
else man 16 "Restrict file upload — in the handler below verify: content sniffed (not extension/Content-Type), size capped, filename randomised, stored non-executable" "$uploads"; fi

man 17 "Trim API responses — confirm explicit response schemas, never raw ORM rows"

# ── 18 · Add security headers ──────────────────────────────────────────────
hdrs=$(files -i 'Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options|helmet\(' | head -4)
if [ -n "$hdrs" ]; then pass 18 "Add security headers ${DIM}(verify live with curl -I)${OFF}"
else fail 18 "no CSP / HSTS / nosniff configured in app or edge config"; fi

# ── 19 · Force HTTPS ───────────────────────────────────────────────────────
# helmet() sets Strict-Transport-Security by default — passing it an options
# object for one directive does not switch the others off. Looking only for the
# literal header name marks a helmet app as missing HSTS when it is not.
hsts=$(files -i 'Strict-Transport-Security|helmet\(' | head -3)
edge=$(grep -E '(^|/)(Caddyfile|nginx\.conf)$' "$TMPD/conf" 2>/dev/null | head -3)
if   [ -n "$hsts" ]; then pass 19 "Force HTTPS"
elif [ -n "$edge" ]; then warn 19 "edge config present but no HSTS header" "$edge"
else fail 19 "no HSTS and no TLS-terminating edge config found"; fi

# ── 20 · Scan dependencies ─────────────────────────────────────────────────
bot=$(find . -maxdepth 3 \( -name 'dependabot.yml' -o -name 'renovate.json' -o -name '.renovaterc*' \) 2>/dev/null | head -1)
ci=$(grep -E '\.github/|gitlab-ci' "$TMPD/conf" 2>/dev/null | tr '\n' '\0' \
     | xargs -0 grep -lEi -- 'npm audit|pip-audit|safety check|snyk|trivy|osv-scanner' 2>/dev/null | head -1)
lock=$(find . -maxdepth 3 \( -name 'package-lock.json' -o -name 'pnpm-lock.yaml' -o -name 'yarn.lock' \
        -o -name 'uv.lock' -o -name 'poetry.lock' \) 2>/dev/null | head -1)
if   [ -n "$bot" ] || [ -n "$ci" ]; then pass 20 "Scan dependencies"
elif [ -n "$lock" ]; then fail 20 "lockfile committed but no dependabot/renovate and no audit step in CI"
else fail 20 "no dependency scanning and no lockfile"; fi

# ── summary ────────────────────────────────────────────────────────────────
echo
printf "  ${BLD}%s${OFF}  ${RED}%d fail${OFF}  ${YEL}%d warn${OFF}  ${GRN}%d pass${OFF}  ${BLU}%d manual${OFF}\n" \
  "$(basename "$ROOT")" "$N_FAIL" "$N_WARN" "$N_PASS" "$N_MAN"
if [ "$N_FAIL" -eq 0 ]; then
  echo "  ${DIM}No mechanical failures. The MANUAL points still need reading — a quiet"
  echo "  scan there means nothing was detected, not that the control exists.${OFF}"
else
  echo "  ${DIM}Fix in risk order: secrets → auth → injection → sessions → exposure → surface.${OFF}"
fi
echo
[ "$N_FAIL" -eq 0 ] || exit 1
exit 0
