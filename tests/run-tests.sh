#!/usr/bin/env bash
#
# Regression suite for the scanner and the taint analyser.
#
# Every case here exists because something got it wrong once. The negative
# cases matter more than the positive ones: a scanner that cries wolf gets
# switched off, and one that passes unsafe code is worse than none at all.
#
#   tests/run-tests.sh          run everything
#   tests/run-tests.sh -v       show each scanner invocation
#
set -uo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCAN="$DIR/../scripts/scan.sh"
TAINT="$DIR/../scripts/taint.py"
VERBOSE=0; [ "${1:-}" = "-v" ] && VERBOSE=1

TMP=$(mktemp -d); trap 'rm -f "$TMP"/* "$TMP"/*/* 2>/dev/null; rm -f "$TMP"/*/.env* 2>/dev/null; rmdir "$TMP"/* "$TMP" 2>/dev/null' EXIT
PASS=0; FAIL=0
if [ -t 1 ]; then G=$'\033[32m'; R=$'\033[31m'; D=$'\033[2m'; O=$'\033[0m'; else G=; R=; D=; O=; fi

ok()   { PASS=$((PASS+1)); printf "  ${G}ok${O}   %s\n" "$1"; }
bad()  { FAIL=$((FAIL+1)); printf "  ${R}FAIL${O} %s\n     ${D}%s${O}\n" "$1" "$2"; }

# expect <label> <fixture-dir> <point> <expected-status>
expect() {
  local label="$1" dir="$2" point="$3" want="$4"
  local got
  got=$(bash "$SCAN" "$dir" 2>&1 | grep -E "^ +[A-Za-z/]+ +$point " | awk '{print $1}' | head -1)
  [ "$VERBOSE" = 1 ] && echo "     scan $dir point $point -> ${got:-none}"
  if [ "$got" = "$want" ]; then ok "$label"; else bad "$label" "point $point: got ${got:-none}, want $want"; fi
}

# expect_exit <label> <dir> <expected-code> [extra args...]
expect_exit() {
  local label="$1" dir="$2" want="$3"; shift 3
  bash "$SCAN" "$dir" "$@" >/dev/null 2>&1; local got=$?
  if [ "$got" = "$want" ]; then ok "$label"; else bad "$label" "exit $got, want $want"; fi
}

mk() { mkdir -p "$TMP/$1"; echo "$TMP/$1"; }

echo
echo "── point 2 · a tracked .env is only a leak if it carries a secret ──"
d=$(mk env-public); (cd "$d" && git init -q . && printf 'NEXT_PUBLIC_API=https://x\n' > .env.production \
  && git add -A && git -c user.email=t@t -c user.name=t commit -qm i) 2>/dev/null
expect "public-only vars pass" "$d" 2 PASS
d=$(mk env-secret); (cd "$d" && git init -q . && printf 'NEXT_PUBLIC_API=https://x\nSTRIPE_SECRET_KEY=sk_live_x\n' > .env.production \
  && git add -A && git -c user.email=t@t -c user.name=t commit -qm i) 2>/dev/null
expect "a real secret fails" "$d" 2 FAIL

echo
echo "── points 10/11 · a frontend-only repo has nowhere to hash or throttle ──"
d=$(mk frontend-only); echo '{"name":"f"}' > "$d/package.json"
mkdir -p "$d/src"; printf 'export const label = "password";\n' > "$d/src/ui.ts"
expect "no backend -> hashing n/a"  "$d" 10 n/a
expect "no backend -> throttle n/a" "$d" 11 n/a

echo
echo "── point 13 · taint decides, not the pattern ──"
d=$(mk sql-tainted); cat > "$d/app.py" <<'PY'
from fastapi import Request
def h(request: Request, db):
    db.execute(text(f"SELECT * FROM u WHERE e = '{request.args['e']}'"))
PY
expect "request value in SQL fails" "$d" 13 FAIL
d=$(mk sql-allowlist); cat > "$d/app.py" <<'PY'
from fastapi import Request
ALLOWED = {"name", "created_at"}
def h(request: Request, db):
    col = "created_at" if request.args.get("s") not in ALLOWED else "name"
    db.execute(text(f"SELECT * FROM u ORDER BY {col}"))
PY
expect "allowlisted identifier does not fail" "$d" 13 WARN
d=$(mk sql-bound); cat > "$d/app.py" <<'PY'
from fastapi import Request
def h(request: Request, db):
    db.execute(text("SELECT * FROM u WHERE e = :e"), {"e": request.args["e"]})
PY
expect "bound parameter passes" "$d" 13 PASS

echo
echo "── point 8 · splat into a model, not into a format string ──"
d=$(mk mass-tainted); cat > "$d/app.py" <<'PY'
from fastapi import Request
async def h(request: Request, db):
    payload = await request.json()
    db.add(Product(**payload))
PY
expect "request body into a model fails" "$d" 8 FAIL
d=$(mk mass-safe); cat > "$d/app.py" <<'PY'
from fastapi import Request
async def h(request: Request, db):
    payload = await request.json()
    tpl = "Hi {name}"
    msg = tpl.format(**{"name": payload["name"]})
    d = {"status": "new"}
    d.update({"note": payload["note"]})
    db.add(Product(name=payload["name"]))
PY
expect "format()/dict.update() do not fail" "$d" 8 MANUAL

echo
echo "── point 9 · a session credential differs from a one-shot step token ──"
d=$(mk sess); mkdir -p "$d/src"; echo '{"name":"a"}' > "$d/package.json"
printf 'localStorage.setItem("access_token", t);\n' > "$d/src/a.ts"
expect "access_token in storage fails" "$d" 9 FAIL
d=$(mk step); mkdir -p "$d/src"; echo '{"name":"a"}' > "$d/package.json"
printf 'sessionStorage.setItem("signup_token", t);\n' > "$d/src/a.ts"
expect "a step token only warns" "$d" 9 WARN

echo
echo "── point 19 · helmet() sets HSTS without naming it ──"
d=$(mk helmet); echo '{"name":"a"}' > "$d/package.json"
printf "const helmet=require('helmet');\napp.use(helmet({contentSecurityPolicy:{}}));\n" > "$d/server.js"
expect "helmet counts as HSTS" "$d" 19 PASS

echo
echo "── generated vendor code is not your code ──"
d=$(mk generated); mkdir -p "$d/lib/generated/prisma"
printf 'await prisma.$executeRawUnsafe(`ALTER USER x WITH PASSWORD ${p}`)\n' > "$d/lib/generated/prisma/client.js"
expect "generated client excluded" "$d" 13 PASS

echo
echo "── baseline · known findings stop failing the build, new ones do not ──"
d=$(mk baseline); (cd "$d" && git init -q . && printf 'API_SECRET=live\n' > .env \
  && git add -A -f && git -c user.email=t@t -c user.name=t commit -qm i) 2>/dev/null
expect_exit "fails before a baseline" "$d" 1
bash "$SCAN" "$d" --write-baseline >/dev/null 2>&1
expect_exit "passes once baselined"  "$d" 0
mkdir -p "$d/src"; echo '{"n":"a"}' > "$d/package.json"
printf 'localStorage.setItem("access_token", t);\n' > "$d/src/new.ts"
expect_exit "a NEW finding fails again" "$d" 1
expect_exit "--no-baseline ignores it"  "$d" 1 --no-baseline

echo
echo "── taint analyser · unit cases ──"
if command -v python3 >/dev/null 2>&1; then
  out=$(python3 "$TAINT" "$TMP/sql-allowlist/app.py" 2>/dev/null | wc -l | tr -d ' ')
  [ "$out" = "0" ] && ok "allowlist branch is not tainted" || bad "allowlist branch is not tainted" "got $out findings"
  out=$(python3 "$TAINT" "$TMP/sql-tainted/app.py" 2>/dev/null | awk -F'\t' '$1=="13"' | wc -l | tr -d ' ')
  [ "$out" = "1" ] && ok "direct request value is tainted" || bad "direct request value is tainted" "got $out findings"
else
  echo "  (python3 absent — taint tests skipped)"
fi

echo
printf "  %d passed, %d failed\n\n" "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
