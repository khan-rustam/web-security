#!/usr/bin/env bash
#
# web-security-baseline — audit a repo against the 20 points.
#
#   scan.sh [path] [options]
#
#   --brief            print only FAIL/WARN lines (for sweeping many repos)
#   --fix              offer to repair the mechanical findings, asking first
#   --yes              with --fix, apply without asking (CI / scripted use)
#   --write-baseline   record today's findings so CI fails only on NEW ones
#   --live URL         also check the headers a running site actually serves
#   --json             machine-readable output
#   --sarif            SARIF 2.1.0, for GitHub code scanning
#   --no-baseline      ignore an existing .wsb-baseline
#
# Exit: 0 = nothing new failed, 1 = one or more new FAIL, 2 = bad path/usage.
#
# Proves 11 of the 20 points by pattern, 2 more by data flow when python3 is
# present (8 and 13), and the headers a live site serves with --live.
# The rest are reported MANUAL — never as a pass. Absence of a bad pattern is
# not presence of a control.

set -uo pipefail

# Resolved before any cd: a relative invocation would otherwise look for
# taint.py inside whatever repo we are scanning.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

ROOT="."; BRIEF=0; FIX=0; ASSUME_YES=0; WRITE_BASELINE=0; USE_BASELINE=1
LIVE_URL=""; JSON=0; SARIF=0
while [ $# -gt 0 ]; do
  case "$1" in
    --brief) BRIEF=1 ;;
    --fix) FIX=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --write-baseline) WRITE_BASELINE=1 ;;
    --no-baseline) USE_BASELINE=0 ;;
    --json) JSON=1; BRIEF=0 ;;
    --sarif) SARIF=1; BRIEF=0 ;;
    --live) shift; LIVE_URL="${1:-}"; [ -n "$LIVE_URL" ] || { echo "scan.sh: --live needs a URL" >&2; exit 2; } ;;
    --live=*) LIVE_URL="${1#--live=}" ;;
    -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "scan.sh: unknown option $1" >&2; exit 2 ;;
    *) ROOT="$1" ;;
  esac
  shift
done
cd "$ROOT" 2>/dev/null || { echo "scan.sh: no such path: $ROOT" >&2; exit 2; }
ROOT="$(pwd)"
BASELINE_FILE="$ROOT/.wsb-baseline"

# ── output + findings model ────────────────────────────────────────────────
if [ -t 1 ] && [ "$JSON" = 0 ] && [ "$SARIF" = 0 ]; then
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; BLU=$'\033[34m'
  DIM=$'\033[2m'; BLD=$'\033[1m'; OFF=$'\033[0m'
else
  RED=; GRN=; YEL=; BLU=; DIM=; BLD=; OFF=
fi

# Findings are collected rather than printed, so the baseline filter, the JSON
# writer and the fixer all read the same list.
#   record <point> <status> <slug> <message> [detail]
# `slug` is the stable identity used for baselining — it must not contain a
# line number, or a finding "moves" every time the file above it changes.
FINDINGS=()
record() {
  local point="$1" status="$2" slug="$3" msg="$4" detail="${5:-}"
  # Details are multi-line. A record must stay ONE line or `cut` reads each
  # line separately and hands back a multi-line "status" that matches no case
  # branch — which silently drops the whole finding. Fold newlines here and
  # unfold them at render time.
  detail="${detail//$'\n'/$'\x1e'}"
  FINDINGS+=("${point}"$'\x1f'"${status}"$'\x1f'"${slug}"$'\x1f'"${msg}"$'\x1f'"${detail}")
}
f_field()  { printf '%s' "$1" | cut -d$'\x1f' -f"$2"; }
f_detail() { printf '%s' "$1" | cut -d$'\x1f' -f5 | tr $'\x1e' '\n'; }

# Severity by point. Not every failure is equal: a signing key with a published
# default is not the same class of problem as a missing dependabot config, and
# printing them identically makes triage guesswork.
severity_of() {
  case "$1" in
    1|2|3|13)      printf 'critical' ;;   # secrets and injection
    6|7|8|9|10|11) printf 'high'     ;;   # authn, authz, sessions
    5|12|15|16|17) printf 'medium'   ;;   # exposure and surface
    *)             printf 'low'      ;;   # 4, 14, 18, 19, 20
  esac
}

pass() { record "$1" PASS   "$1:ok"       "$2"; }
man()  { record "$1" MANUAL "$1:manual"   "$2" "${3:-}"; }
skip() { record "$1" NA     "$1:na"       "$2"; }
warn() { record "$1" WARN   "$2"          "$3" "${4:-}"; }
fail() { record "$1" FAIL   "$2"          "$3" "${4:-}"; }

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
     -o -name '*.mjs' -o -name '*.dart' -o -name '*.go' -o -name '*.rb' -o -name '*.php' \
     -o -name '*.java' -o -name '*.kt' -o -name '*.cs' -o -name '*.rs' \) -print 2>/dev/null > "$TMPD/all"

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
# Go, PHP, Ruby, Java, .NET spellings of the same two ideas.
PAT+='|password_hash\(|BCryptPasswordEncoder|has_secure_password|Devise|IPasswordHasher'
PAT+='|md5\.Sum|sha1\.Sum|Digest::MD5|Digest::SHA1'
PAT+='|password'
PAT+='|slowapi|limiter\.limit|rateLimit|express-rate-limit|Throttler|@Throttle|flask_limiter|Limiter\('
PAT+='|TOO_MANY_REQUESTS|_throttl|throttled|rate_limit|429'
PAT+='|tollbooth|httprate|rate\.Limiter|golang\.org/x/time/rate|Rack::Attack|bucket4j|RateLimiter'
PAT+='|/login|/signin|/auth/token|def login|func [Ll]ogin|post .[\x27"]/login|Route::post'
PAT+='|execute\(\s*f["'"'"']|text\(\s*f["'"'"']|queryRawUnsafe|executeRawUnsafe'
# SQL assembled by concatenation or interpolation — the classic in Go, PHP,
# Ruby and Java, none of which have an f-string to grep for.
PAT+='|(SELECT\s+[A-Za-z0-9_*,.()\s]+\s+FROM\s|INSERT\s+INTO\s+[A-Za-z0-9_"]|UPDATE\s+[A-Za-z0-9_"]+\s+SET\s|DELETE\s+FROM\s+[A-Za-z0-9_"])[^"]*"\s*\+'
PAT+='|(SELECT\s+[A-Za-z0-9_*,.()\s]+\s+FROM\s|INSERT\s+INTO\s+[A-Za-z0-9_"]|UPDATE\s+[A-Za-z0-9_"]+\s+SET\s|DELETE\s+FROM\s+[A-Za-z0-9_"])[^"'"'"']*(\$\{?[A-Za-z_]|#\{)'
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
    ( tr '\n' '\0' < "$c" | xargs -0 grep -HnEi -- "$PAT" 2>/dev/null > "$c.out" ) &
    while [ "$(jobs -pr | wc -l)" -ge "$JOBS" ]; do wait -n 2>/dev/null || break; done
  done
  wait
  cat "$TMPD"/chunk.*.out > "$TMPD/hits" 2>/dev/null || true
fi
grep -vEi "$NON_PROD" "$TMPD/hits" > "$TMPD/prod" 2>/dev/null || true
# Python production files only — the taint pass reads whole files, not hits.
grep -E '\.py$' "$TMPD/all" | grep -vEi "$NON_PROD" > "$TMPD/prodfiles" 2>/dev/null || true

# q [grep-flags] <regex> → matching production lines
q() { [ -s "$TMPD/prod" ] || return 1; grep -E "$@" "$TMPD/prod" 2>/dev/null; }
# files <grep-flags> <regex> → source+config files containing the pattern
files() { { cat "$TMPD/all" "$TMPD/conf"; } | tr '\n' '\0' | xargs -0 grep -lE "$@" 2>/dev/null; }

# ── data flow (points 8 and 13) ────────────────────────────────────────────
# Patterns can see that an f-string reaches execute(); only the AST can say
# whether the interpolated value came from the request or from an allowlist.
TAINT_13=""; TAINT_8=""; TAINT_RAN=0
if command -v python3 >/dev/null 2>&1 && [ -s "$TMPD/prodfiles" ] && [ -f "$SCRIPT_DIR/taint.py" ]; then
  TAINT_RAN=1
  taint_out=$(tr '\n' '\0' < "$TMPD/prodfiles" | xargs -0 python3 "$SCRIPT_DIR/taint.py" 2>/dev/null)
  TAINT_13=$(printf '%s\n' "$taint_out" | awk -F'\t' '$1=="13"{print $2": "$3}' | grep -v '^$')
  TAINT_8=$(printf '%s\n' "$taint_out" | awk -F'\t' '$1=="8"{print $2": "$3}' | grep -v '^$')
fi

IS_GIT=$(git rev-parse --git-dir >/dev/null 2>&1 && echo yes || echo no)

# Does this repo contain a server at all? Marking points 10 and 11 "n/a" is only
# honest for a pure frontend — get it wrong on a real backend and the scanner
# reports a false pass, which is the one outcome worse than reporting nothing.
HAS_BACKEND=no
BACKEND_LANGS=""
_manifest() { find . -maxdepth 4 \( "${PRUNE[@]}" \) -prune -o -name "$1" -print 2>/dev/null | grep -q .; }
_manifest 'requirements.txt' || _manifest 'pyproject.toml' || _manifest 'Pipfile' && BACKEND_LANGS="$BACKEND_LANGS python"
_manifest 'go.mod'        && BACKEND_LANGS="$BACKEND_LANGS go"
_manifest 'Gemfile'       && BACKEND_LANGS="$BACKEND_LANGS ruby"
_manifest 'composer.json' && BACKEND_LANGS="$BACKEND_LANGS php"
_manifest 'pom.xml'       && BACKEND_LANGS="$BACKEND_LANGS java"
_manifest 'build.gradle'  && BACKEND_LANGS="$BACKEND_LANGS java"
_manifest 'Cargo.toml'    && BACKEND_LANGS="$BACKEND_LANGS rust"
_manifest 'nest-cli.json' && BACKEND_LANGS="$BACKEND_LANGS node"
find . -maxdepth 4 \( "${PRUNE[@]}" \) -prune -o -name '*.csproj' -print 2>/dev/null | grep -q . \
  && BACKEND_LANGS="$BACKEND_LANGS dotnet"
grep -qE '/app/api/.*/route\.(ts|js)$|/pages/api/' "$TMPD/all" 2>/dev/null && BACKEND_LANGS="$BACKEND_LANGS node"
q -qi 'express|fastify|@nestjs|mongoose' && BACKEND_LANGS="$BACKEND_LANGS node"
BACKEND_LANGS=$(printf '%s' "$BACKEND_LANGS" | tr ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' ')
[ -n "$BACKEND_LANGS" ] && HAS_BACKEND=yes

# Languages whose auth/SQL idioms this scanner actually knows. Anything else
# gets MANUAL rather than a verdict it has not earned.
ANALYSED="python node go ruby php dotnet"
UNANALYSED=""
for lang in $BACKEND_LANGS; do
  case " $ANALYSED " in *" $lang "*) ;; *) UNANALYSED="$UNANALYSED $lang" ;; esac
done

# ── 1 · Hide API keys ──────────────────────────────────────────────────────
bundle=$(find .next/static -type f -name '*.js' 2>/dev/null | head -400 | tr '\n' '\0' \
         | xargs -0 grep -lE -- '(NEXT_PUBLIC|VITE)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD)' 2>/dev/null | head -3)
exposed=$(q '(NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD)')
if   [ -n "$bundle" ];  then fail 1 "1:secret-in-bundle" "secret-named var found inside the built client bundle" "$bundle"
elif [ -n "$exposed" ]; then fail 1 "1:public-env-secret" "secret-named var exposed via a public env prefix" "$exposed"
else pass 1 "Hide API keys"; fi

# ── 2 · Purge git secrets ──────────────────────────────────────────────────
# A tracked .env holding only client-public vars is a deliberate, harmless
# pattern. Only flag files carrying something that is actually a secret.
if [ "$IS_GIT" = no ]; then
  warn 2 "2:not-a-repo" "not a git repository — history cannot be checked, and nothing is recoverable"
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
  if   [ -n "$leaking" ];  then fail 2 "2:tracked-env-secret" "a tracked .env carries a non-public variable — rotate it, then purge" "$leaking"
  elif [ -n "$tracked" ];  then pass 2 "Purge git secrets ${DIM}(tracked .env holds only client-public vars)${OFF}"
  elif [ -n "$history" ];  then warn 2 "2:env-in-history" ".env appears in history — confirm those credentials were rotated" "$history"
  else pass 2 "Purge git secrets"; fi
fi

# ── 3 · Use public DB key ──────────────────────────────────────────────────
dbleak=$(q '(NEXT_PUBLIC|VITE|EXPO_PUBLIC)_[A-Z0-9_]*(DATABASE_URL|SERVICE_ROLE|SERVICE_KEY|DB_PASSWORD|MONGODB_URI)'; q -i 'service_role')
if [ -n "$dbleak" ]; then fail 3 "3:client-db-credential" "a privileged database credential is reachable client-side" "$dbleak"
else pass 3 "Use public DB key"; fi

man 4 "Enable RLS — confirm policies exist, or that the DB is private AND point 7 holds"
man 5 "Encrypt sensitive data — confirm PII/KYC encrypted at rest and absent from logs"

# ── 6 · Enforce server-side auth ───────────────────────────────────────────
mw=$(find . -maxdepth 3 \( "${PRUNE[@]}" \) -prune -o \( -name 'middleware.ts' -o -name 'middleware.js' \) -print 2>/dev/null | head -1)
if [ -n "$mw" ] && grep -qiE 'redirect|auth|session|token' "$mw" 2>/dev/null; then
  warn 6 "6:middleware-only-auth" "middleware gates routes — verify each handler re-checks (CVE-2025-29927 bypasses middleware)" "$mw"
else
  man 6 "Enforce server-side auth — confirm every protected handler re-checks the session"
fi

man 7 "Lock record access — confirm every query filters on session owner/tenant, 404 on miss"

# ── 8 · Block field tampering ──────────────────────────────────────────────
massassign=$(q '\w+\(\*\*(data|payload|body)\)|Object\.assign\(\s*\w+,\s*req\.body|\.\.\.(req\.body|payload)')
if   [ -n "$TAINT_8" ]; then
  fail 8 "8:mass-assignment-tainted" "request data is splatted into a model — every field it carries is settable" "$TAINT_8"
elif [ -n "$massassign" ]; then
  warn 8 "8:mass-assignment" "unfiltered dict/spread into a model — verify fields are allowlisted" "$massassign"
else man 8 "Block field tampering — confirm schemas reject unknown fields"; fi

# ── 9 · Secure session cookies ─────────────────────────────────────────────
# A long-lived session credential in web storage is a finding. A single-use step
# token in a multi-stage flow is weaker — separate them or the real hits drown.
sess=$(q -i '(localStorage|sessionStorage)\.setItem\(\s*["'"'"'][^"'"'"']*(access_?token|refresh_?token|session_?token|id_?token|jwt)')
sess_exact=$(q -i '(localStorage|sessionStorage)\.setItem\(\s*["'"'"']token["'"'"']')
# A hoisted key defeats a literal-only match: `localStorage.setItem(
# ACCESS_TOKEN_KEY, …)` is the same bug written differently, and a pressure
# test caught the scanner passing exactly that. Also catch the token appearing
# as the stored VALUE, whatever the key is called.
sess_const=$(q -i '(localStorage|sessionStorage)\.setItem\(\s*[A-Za-z_$][A-Za-z0-9_$]*(TOKEN|JWT|AUTH|SESSION)')
sess_val=$(q -i '(localStorage|sessionStorage)\.setItem\([^,]+,\s*[^)]*(access_?token|refresh_?token|id_?token)')
sess=$(printf '%s\n%s\n%s\n%s' "$sess" "$sess_exact" "$sess_const" "$sess_val" | grep -v '^$' | sort -u)
anytok=$(q -i '(localStorage|sessionStorage)\.setItem\(\s*["'"'"'][^"'"'"']*(token|auth)')
steptok=$(comm -13 <(echo "$sess" | sort -u) <(echo "$anytok" | sort -u) 2>/dev/null | grep -v '^$')
cookies=$(q 'set_cookie\(|res\.cookie\(|cookies\.set\(')
httponly=$(q -i 'httponly')
if   [ -n "$sess" ];    then fail 9 "9:token-in-web-storage" "session credential written to web storage — any XSS steals the session" "$sess"
elif [ -n "$cookies" ] && [ -z "$httponly" ]; then fail 9 "9:cookie-no-httponly" "cookies are set but httpOnly never appears" "$cookies"
elif [ -n "$steptok" ]; then warn 9 "9:step-token-in-storage" "a short-lived step token is in web storage — confirm it is single-use, not a session" "$steptok"
elif [ -n "$cookies" ]; then pass 9 "Secure session cookies ${DIM}(confirm Secure + SameSite too)${OFF}"
else man 9 "Secure session cookies — no cookie or storage writes found; confirm how sessions are held"; fi

# ── 10 · Hash passwords ────────────────────────────────────────────────────
strong=$(q -i 'argon2|bcrypt|scrypt|PasswordHasher|pbkdf2|password_hash\(|BCryptPasswordEncoder|has_secure_password|Devise|IPasswordHasher')
weak=$(q -i '(md5|sha1)\(\s*(password|passwd|pwd)|hashlib\.(md5|sha1|sha256)\(\s*(password|passwd)|md5\.Sum|sha1\.Sum|Digest::(MD5|SHA1)')
haspw=$(q -i 'password' | head -1)
if   [ "$HAS_BACKEND" = no ]; then skip 10 "Hash passwords ${DIM}(no server-side code here — this control must exist wherever the API lives)${OFF}"
elif [ -n "$weak" ];   then fail 10 "10:weak-password-hash" "password hashed with a non-adaptive digest" "$weak"
elif [ -n "$strong" ]; then pass 10 "Hash passwords"
elif [ -n "$UNANALYSED" ]; then man 10 "Hash passwords — this repo contains$UNANALYSED, whose idioms are not analysed here; check by hand"
elif [ -n "$UNANALYSED" ]; then man 10 "Hash passwords — this repo contains$UNANALYSED, whose idioms are not analysed here; check by hand"
elif [ -z "$haspw" ];  then skip 10 "Hash passwords (no local password handling)"
else fail 10 "10:no-password-hasher" "passwords handled but no argon2/bcrypt/scrypt anywhere"; fi

# ── 11 · Rate limit login ──────────────────────────────────────────────────
# Hand-rolled throttles are legitimate — look for the behaviour (a 429), not
# only for a named library.
limiter=$(q -i 'slowapi|limiter\.limit|rateLimit|express-rate-limit|Throttler|@Throttle|flask_limiter|Limiter\(|TOO_MANY_REQUESTS|_throttl|throttled|rate_limit|\b429\b|tollbooth|httprate|rate\.Limiter|Rack::Attack|bucket4j')
login=$(q -i '/login|/signin|/auth/token|def login|func [Ll]ogin|Route::post\([^)]*login' | head -1)
if   [ "$HAS_BACKEND" = no ]; then skip 11 "Rate limit login ${DIM}(no server-side code here — this control must exist wherever the API lives)${OFF}"
# Coverage is checked before "no login endpoint": in a language whose routing
# idioms are unknown, finding no login route proves nothing.
elif [ -n "$UNANALYSED" ]; then man 11 "Rate limit login — this repo contains$UNANALYSED, whose idioms are not analysed here; check by hand"
elif [ -z "$login" ];   then skip 11 "Rate limit login (no login endpoint found)"
elif [ -n "$limiter" ]; then pass 11 "Rate limit login ${DIM}(confirm it covers login, reset and OTP)${OFF}"
else fail 11 "11:no-login-rate-limit" "a login endpoint exists with no rate limiter anywhere in the codebase"; fi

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
# Languages without f-strings build SQL by concatenation or interpolation.
concat=$(q '(SELECT\s+[A-Za-z0-9_*,.()\s]+\s+FROM\s|INSERT\s+INTO\s+[A-Za-z0-9_"]|UPDATE\s+[A-Za-z0-9_"]+\s+SET\s|DELETE\s+FROM\s+[A-Za-z0-9_"])[^"]*"\s*\+' | grep -vE '\.(ts|tsx|js|jsx|mjs):')
# JS/TS are excluded here on purpose: `${x}` is universal in those files and
# tagged templates (Kysely, Prisma `$queryRaw`) already parameterise. Their raw
# escape hatch is covered by the queryRawUnsafe check above.
interp=$(q '(SELECT\s+[A-Za-z0-9_*,.()\s]+\s+FROM\s|INSERT\s+INTO\s+[A-Za-z0-9_"]|UPDATE\s+[A-Za-z0-9_"]+\s+SET\s|DELETE\s+FROM\s+[A-Za-z0-9_"])[^"'"'"']*(\$\{?[A-Za-z_]|#\{)' | grep -vE '\.(ts|tsx|js|jsx|mjs|dart):')
if   [ -n "$TAINT_13" ]; then fail 13 "13:sql-injection" "request data reaches SQL as text ${DIM}(proven by data flow)${OFF}" "$TAINT_13"
elif [ -n "$unsafe" ]; then fail 13 "13:sql-injection" "request data reaches SQL as text" "$unsafe"
elif [ -n "$rawapi" ]; then warn 13 "13:raw-unsafe-api" "raw-unsafe query API in use — confirm every interpolated value is allowlisted or regex-validated, and user values use \$N placeholders" "$rawapi"
elif [ -n "$concat" ]; then fail 13 "13:sql-concatenation" "SQL assembled by string concatenation — bind the value instead" "$concat"
elif [ -n "$interp" ]; then fail 13 "13:sql-interpolation" "a variable is interpolated into SQL text — bind it instead" "$interp"
elif [ -n "$ident" ];  then warn 13 "13:sql-identifier" "identifier interpolated into SQL — confirm it is schema metadata, never request-derived" "$ident"
elif [ -n "$UNANALYSED" ]; then man 13 "Parameterised queries — this repo contains$UNANALYSED, whose idioms are not analysed here; check by hand"
else pass 13 "Parameterised queries"; fi

man 14 "Validate all input — confirm strict server-side schemas at every boundary"

# ── 15 · Escape user content ───────────────────────────────────────────────
rawhtml=$(q 'dangerouslySetInnerHTML|v-html|\.innerHTML\s*=')
sanitiser=$(q -i 'DOMPurify|sanitize-html|bleach')
if   [ -z "$rawhtml" ];   then pass 15 "Escape user content"
elif [ -n "$sanitiser" ]; then pass 15 "Escape user content ${DIM}(sanitiser present — confirm it wraps every sink)${OFF}"
else warn 15 "15:unsanitised-html" "raw HTML injected with no sanitiser present — verify the content is static" "$rawhtml"; fi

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
if [ -n "$hdrs" ]; then
  if [ -n "$LIVE_URL" ]; then pass 18 "Add security headers ${DIM}(configured)${OFF}"
  else pass 18 "Add security headers ${DIM}(configured — confirm with --live URL)${OFF}"; fi
else fail 18 "18:no-security-headers" "no CSP / HSTS / nosniff configured in app or edge config"; fi

# ── 19 · Force HTTPS ───────────────────────────────────────────────────────
# helmet() sets Strict-Transport-Security by default — passing it an options
# object for one directive does not switch the others off. Looking only for the
# literal header name marks a helmet app as missing HSTS when it is not.
hsts=$(files -i 'Strict-Transport-Security|helmet\(' | head -3)
edge=$(grep -E '(^|/)(Caddyfile|nginx\.conf)$' "$TMPD/conf" 2>/dev/null | head -3)
if   [ -n "$hsts" ]; then
  if [ -n "$LIVE_URL" ]; then pass 19 "Force HTTPS ${DIM}(configured)${OFF}"
  else pass 19 "Force HTTPS ${DIM}(configured — confirm with --live URL)${OFF}"; fi
elif [ -n "$edge" ]; then warn 19 "19:edge-without-hsts" "edge config present but no HSTS header" "$edge"
else fail 19 "19:no-hsts" "no HSTS and no TLS-terminating edge config found"; fi

# ── 20 · Scan dependencies ─────────────────────────────────────────────────
bot=$(find . -maxdepth 3 \( -name 'dependabot.yml' -o -name 'renovate.json' -o -name '.renovaterc*' \) 2>/dev/null | head -1)
ci=$(grep -E '\.github/|gitlab-ci' "$TMPD/conf" 2>/dev/null | tr '\n' '\0' \
     | xargs -0 grep -lEi -- 'npm audit|pip-audit|safety check|snyk|trivy|osv-scanner' 2>/dev/null | head -1)
lock=$(find . -maxdepth 3 \( -name 'package-lock.json' -o -name 'pnpm-lock.yaml' -o -name 'yarn.lock' \
        -o -name 'uv.lock' -o -name 'poetry.lock' \) 2>/dev/null | head -1)
if   [ -n "$bot" ] || [ -n "$ci" ]; then pass 20 "Scan dependencies ${DIM}(configured — confirm it actually runs and that advisories get acted on)${OFF}"
elif [ -n "$lock" ]; then fail 20 "20:no-dependency-scanning" "lockfile committed but no dependabot/renovate and no audit step in CI"
else fail 20 "20:no-lockfile-no-scanning" "no dependency scanning and no lockfile"; fi

# ── baseline ───────────────────────────────────────────────────────────────
# A baseline lets an existing repo adopt this in CI without the build going red
# forever: known findings still print, but only NEW ones affect the exit code.
declare -a BASELINE=()
if [ "$USE_BASELINE" = 1 ] && [ -f "$BASELINE_FILE" ]; then
  while IFS= read -r line; do
    case "$line" in ''|'#'*) continue ;; esac
    BASELINE+=("$line")
  done < "$BASELINE_FILE"
fi
is_baselined() {
  local slug="$1" b
  for b in ${BASELINE+"${BASELINE[@]}"}; do [ "$b" = "$slug" ] && return 0; done
  return 1
}

if [ "$WRITE_BASELINE" = 1 ]; then
  {
    echo "# web-security-baseline — accepted findings."
    echo "# Findings listed here still print, but do not fail the build."
    echo "# Delete a line once it is genuinely fixed; never add one to silence a"
    echo "# finding you have not read."
    for f in ${FINDINGS+"${FINDINGS[@]}"}; do
      st=$(f_field "$f" 2); [ "$st" = FAIL ] || [ "$st" = WARN ] || continue
      f_field "$f" 3
    done | sort -u
  } > "$BASELINE_FILE"
  echo "Wrote $(grep -cv '^#' "$BASELINE_FILE") accepted findings to ${BASELINE_FILE#$ROOT/}"
fi

# ── live check (point 18/19 as actually served) ────────────────────────────
if [ -n "$LIVE_URL" ]; then
  if ! command -v curl >/dev/null 2>&1; then
    record 18 MANUAL "18:live-skipped" "--live needs curl, which is not installed"
  else
    hdrs=$(curl -sSIL --max-time 15 "$LIVE_URL" 2>/dev/null | tr -d '\r')
    if [ -z "$hdrs" ]; then
      record 18 FAIL "18:live-unreachable" "could not reach $LIVE_URL"
    else
      missing=""
      for h in Strict-Transport-Security Content-Security-Policy X-Content-Type-Options Referrer-Policy; do
        echo "$hdrs" | grep -qi "^$h:" || missing="$missing $h"
      done
      if [ -n "$missing" ]; then
        record 18 FAIL "18:live-missing-headers" "configured but NOT served — the live site is missing:$missing" "$LIVE_URL"
      else
        record 18 PASS "18:live-ok" "Headers actually served ${DIM}($LIVE_URL)${OFF}"
      fi
      # Plain HTTP must not answer with content.
      http_url="http://${LIVE_URL#*://}"
      code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$http_url" 2>/dev/null || echo 000)
      case "$code" in
        30*) record 19 PASS "19:live-redirect" "HTTPS actually enforced ${DIM}(http:// → $code)${OFF}" ;;
        000) record 19 PASS "19:live-no-http" "HTTPS actually enforced ${DIM}(plain HTTP refuses)${OFF}" ;;
        *)   record 19 FAIL "19:live-serves-http" "plain HTTP answers $code instead of redirecting" "$http_url" ;;
      esac
    fi
  fi
fi

# ── fix ────────────────────────────────────────────────────────────────────
# Only the findings whose repair is unambiguous. Anything that needs a judgement
# call — rotating a leaked credential, moving a token out of localStorage —
# is described, never performed.
confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  [ -t 0 ] || { echo "     ${DIM}(not a terminal — rerun with --yes to apply)${OFF}"; return 1; }
  printf "     apply this fix? [y/N] "
  local reply; read -r reply </dev/tty || return 1
  case "$reply" in [yY]|[yY][eE][sS]) return 0 ;; *) return 1 ;; esac
}

fix_dependabot() {
  local eco="" d
  while IFS= read -r d; do
    [ -n "$d" ] && eco="$eco  - package-ecosystem: npm
    directory: \"$d\"
    schedule: { interval: weekly }
    open-pull-requests-limit: 5
"
  done < <(find . -maxdepth 3 -name package.json -not -path '*/node_modules/*' -not -path '*/.next/*' \
           -not -path '*/dist/*' -not -path '*/build/*' -not -path '*/generated/*' 2>/dev/null \
           | sed 's|/package.json$||; s|^\.$|/|; s|^\.||; s|^$|/|' | sort -u)
  while IFS= read -r d; do
    [ -n "$d" ] && eco="$eco  - package-ecosystem: pip
    directory: \"$d\"
    schedule: { interval: weekly }
    open-pull-requests-limit: 5
"
  done < <(find . -maxdepth 3 \( -name requirements.txt -o -name pyproject.toml \) \
           -not -path '*/node_modules/*' -not -path '*/.venv/*' -not -path '*/venv/*' 2>/dev/null \
           | sed 's|/[^/]*$||; s|^\.$|/|; s|^\.||; s|^$|/|' | sort -u)
  [ -z "$eco" ] && { echo "     no manifests found — nothing to configure"; return 1; }
  mkdir -p .github
  { echo "# Point 20 of web-security-baseline: dependencies are scanned, not assumed."
    echo "version: 2"; echo "updates:"; printf '%s' "$eco"; } > .github/dependabot.yml
  echo "     wrote .github/dependabot.yml ($(grep -c 'package-ecosystem' .github/dependabot.yml) ecosystems)"
}

fix_next_headers() {
  local cfg
  cfg=$(find . -maxdepth 3 -name 'next.config.*' -not -path '*/node_modules/*' 2>/dev/null | head -1)
  [ -z "$cfg" ] && { echo "     no next.config.* — set headers at your edge/proxy instead"; return 1; }
  grep -q "Strict-Transport-Security" "$cfg" && { echo "     $cfg already sets HSTS"; return 1; }
  grep -q "async headers()" "$cfg" && {
    echo "     $cfg already defines headers() — add the missing keys by hand,"
    echo "     ${DIM}merging rather than replacing is not safe to automate${OFF}"; return 1; }
  python3 - "$cfg" <<'PYFIX'
import re, sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
block = """  // Points 18 and 19 of web-security-baseline. Set at the app so they hold
  // regardless of what sits in front of it in any given environment.
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
          { key: 'Content-Security-Policy', value: "frame-ancestors 'self'; object-src 'none'" },
        ],
      },
    ];
  },
"""
# insert as the first key of the config object literal
m = re.search(r"(const\s+\w+\s*(?::\s*NextConfig)?\s*=\s*\{)", s)
if not m:
    print("     could not locate the config object — add the block by hand"); sys.exit(1)
p.write_text(s[:m.end()] + "\n" + block + s[m.end():])
print("     added a headers() block to " + str(p))
PYFIX
}

fix_untrack_env() {
  echo "     ${RED}Not automated on purpose.${OFF} Untracking does not un-leak:"
  echo "     the value is still in history and in every existing clone."
  echo "     1. rotate the credential first"
  echo "     2. git rm --cached <file> && echo '<file>' >> .gitignore"
  echo "     3. purge history: git filter-repo --path <file> --invert-paths"
  return 1
}

if [ "$FIX" = 1 ]; then
  echo
  echo "${BLD}fix${OFF}  ${DIM}reviewing repairable findings${OFF}"
  fixed=0
  for f in ${FINDINGS+"${FINDINGS[@]}"}; do
    st=$(f_field "$f" 2); sl=$(f_field "$f" 3); ms=$(f_field "$f" 4)
    [ "$st" = FAIL ] || continue
    case "$sl" in
      20:no-dependency-scanning|20:no-lockfile-no-scanning)
        echo; echo "  ${YEL}$sl${OFF} — $ms"
        echo "     ${DIM}fix: write .github/dependabot.yml covering every manifest${OFF}"
        confirm && { fix_dependabot && fixed=$((fixed+1)); } ;;
      18:no-security-headers|19:no-hsts)
        echo; echo "  ${YEL}$sl${OFF} — $ms"
        echo "     ${DIM}fix: add a headers() block to next.config.*${OFF}"
        confirm && { fix_next_headers && fixed=$((fixed+1)); } ;;
      2:tracked-env-secret)
        echo; echo "  ${YEL}$sl${OFF} — $ms"; fix_untrack_env ;;
      *)
        echo; echo "  ${DIM}$sl — needs a judgement call, not automated${OFF}" ;;
    esac
  done
  echo
  echo "  ${BLD}$fixed fix(es) applied.${OFF} ${DIM}Re-run to confirm, and review the diff before committing.${OFF}"
  echo
fi

# ── render ─────────────────────────────────────────────────────────────────
N_FAIL=0; N_NEW_FAIL=0; N_WARN=0; N_PASS=0; N_MAN=0; N_KNOWN=0

if [ "$SARIF" = 1 ]; then
  # SARIF 2.1.0 — what GitHub code scanning ingests.
  {
    printf '{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","runs":[{'
    printf '"tool":{"driver":{"name":"web-security-baseline","informationUri":"https://github.com/khan-rustam/web-security","rules":[]}},'
    printf '"results":['
    first=1
    for f in ${FINDINGS+"${FINDINGS[@]}"}; do
      st=$(f_field "$f" 2); [ "$st" = FAIL ] || [ "$st" = WARN ] || continue
      pt=$(f_field "$f" 1); sl=$(f_field "$f" 3); ms=$(f_field "$f" 4); dt=$(f_detail "$f")
      loc=$(printf '%s' "$dt" | head -1 | sed 's/:[0-9]*:.*$//; s/^ *//')
      [ -n "$loc" ] || loc="."
      sev=$( [ "$st" = FAIL ] && echo error || echo warning )
      [ "$first" = 1 ] || printf ','; first=0
      printf '{"ruleId":%s,"level":"%s","message":{"text":%s},"locations":[{"physicalLocation":{"artifactLocation":{"uri":%s}}}]}' \
        "$(printf '%s' "$sl" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
        "$sev" \
        "$(printf 'point %s: %s' "$pt" "$ms" | python3 -c 'import json,sys,re; print(json.dumps(re.sub(r"\x1b\[[0-9;]*m","",sys.stdin.read())))')" \
        "$(printf '%s' "${loc#./}" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
    done
    printf ']}]}\n'
  }
elif [ "$JSON" = 1 ]; then
  printf '{\n  "root": "%s",\n  "findings": [\n' "$ROOT"
  first=1
  for f in ${FINDINGS+"${FINDINGS[@]}"}; do
    pt=$(f_field "$f" 1); st=$(f_field "$f" 2); sl=$(f_field "$f" 3); ms=$(f_field "$f" 4)
    known=false; is_baselined "$sl" && known=true
    [ "$first" = 1 ] || printf ',\n'; first=0
    printf '    {"point": %s, "status": "%s", "id": "%s", "severity": "%s", "message": %s, "baselined": %s}' \
      "$pt" "$st" "$sl" "$(severity_of "$pt")" "$(printf '%s' "$ms" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" "$known"
  done
  printf '\n  ]\n}\n'
else
  echo
  echo "${BLD}web-security-baseline${OFF}  ${DIM}${ROOT}${OFF}"
  [ ${#BASELINE[@]} -gt 0 ] && echo "${DIM}baseline: ${#BASELINE[@]} accepted finding(s)${OFF}"
  if [ -n "$UNANALYSED" ]; then
    echo "  ${YEL}Partial coverage:${OFF} this repo contains${UNANALYSED}, whose auth and SQL"
    echo "  ${DIM}idioms this scanner does not know. Language-dependent points are reported"
    echo "  MANUAL rather than passed — read them yourself.${OFF}"
  fi
  echo
  for f in ${FINDINGS+"${FINDINGS[@]}"}; do
    pt=$(f_field "$f" 1); st=$(f_field "$f" 2); sl=$(f_field "$f" 3)
    ms=$(f_field "$f" 4); dt=$(f_detail "$f")
    known=0; is_baselined "$sl" && known=1
    tag=""; [ "$known" = 1 ] && tag=" ${DIM}(known)${OFF}"
    case "$st" in
      PASS)   N_PASS=$((N_PASS+1)); [ "$BRIEF" = 1 ] || printf "  ${GRN}PASS${OFF}   %-2s %s\n" "$pt" "$ms" ;;
      MANUAL) N_MAN=$((N_MAN+1));  [ "$BRIEF" = 1 ] || { printf "  ${BLU}MANUAL${OFF} %-2s %s\n" "$pt" "$ms"; [ -n "$dt" ] && printf "${DIM}%s${OFF}\n" "$(echo "$dt" | head -3 | cut -c1-150 | sed 's/^/           /')"; } ;;
      NA)     [ "$BRIEF" = 1 ] || printf "  ${DIM}n/a    %-2s %s${OFF}\n" "$pt" "$ms" ;;
      WARN)   N_WARN=$((N_WARN+1)); [ "$known" = 1 ] && N_KNOWN=$((N_KNOWN+1))
              printf "  ${YEL}WARN${OFF}   %-2s %s%s ${DIM}[%s]${OFF}\n" "$pt" "$ms" "$tag" "$(severity_of "$pt")"
              [ -n "$dt" ] && printf "${DIM}%s${OFF}\n" "$(echo "$dt" | head -3 | cut -c1-150 | sed 's/^/           /')" ;;
      FAIL)   N_FAIL=$((N_FAIL+1))
              if [ "$known" = 1 ]; then N_KNOWN=$((N_KNOWN+1)); else N_NEW_FAIL=$((N_NEW_FAIL+1)); fi
              printf "  ${RED}FAIL${OFF}   %-2s %s%s ${DIM}[%s]${OFF}\n" "$pt" "$ms" "$tag" "$(severity_of "$pt")"
              [ -n "$dt" ] && printf "${DIM}%s${OFF}\n" "$(echo "$dt" | head -5 | cut -c1-150 | sed 's/^/           /')" ;;
    esac
  done
  echo
  printf "  ${BLD}%s${OFF}  ${RED}%d fail${OFF}  ${YEL}%d warn${OFF}  ${GRN}%d pass${OFF}  ${BLU}%d manual${OFF}" \
    "$(basename "$ROOT")" "$N_FAIL" "$N_WARN" "$N_PASS" "$N_MAN"
  [ "$N_KNOWN" -gt 0 ] && printf "  ${DIM}(%d known)${OFF}" "$N_KNOWN"
  echo
  if [ "$N_NEW_FAIL" -eq 0 ]; then
    echo "  ${DIM}No new mechanical failures. The MANUAL points still need reading — a"
    echo "  quiet scan there means nothing was detected, not that the control exists.${OFF}"
  else
    echo "  ${DIM}Fix in risk order: secrets → auth → injection → sessions → exposure → surface.${OFF}"
  fi
  echo
fi

[ "$N_NEW_FAIL" -eq 0 ] || exit 1
exit 0
