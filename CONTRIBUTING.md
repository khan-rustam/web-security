# Contributing

## The one rule

**Every change to a check needs a test in both directions.** A rule that catches
the bad case is half a rule; the half that matters is the one that leaves
correct code alone. Every pattern in here was loosened at least once because it
fired on code that was already right.

```bash
tests/run-tests.sh        # 31 cases, fixtures generated on the fly, no network
```

Add yours to `tests/run-tests.sh` next to the related group. Fixtures are written
inline so the suite stays self-contained.

## Adding a language

The scanner reads Python, TS/JS, Go, Ruby, PHP, Dart and .NET. To add one:

1. Add its extensions to the `find` in the corpus block of `scripts/scan.sh`.
2. Add its manifest to the `_manifest` chain so `BACKEND_LANGS` picks it up.
3. Add it to `ANALYSED` — **only after** steps 4 and 5.
4. Add its idioms to `PAT` (the single combined sweep) *and* to the individual
   point queries. Both, or the line never reaches the hit file.
5. Add a passing fixture and a failing fixture to the test suite.

Until a language is in `ANALYSED`, its repos correctly get MANUAL instead of a
verdict. Leaving it out is not a bug — claiming coverage you do not have is.

## Things worth knowing before you edit scan.sh

- **Records are one line.** A finding detail is multi-line; `record()` folds
  newlines to `\x1e` because `cut` reads each line as its own record, and a
  multi-line status field silently drops the whole finding.
- **`PAT+=` lines start with `|`.** Miss it and the alternation concatenates
  into a pattern that matches nothing — quietly.
- **Never fan out into a shared pipe.** Concurrent `grep` writes interleave and
  splice two files into one fabricated match. Chunk to per-worker files.
- **`grep` omits the filename when given exactly one file.** `-H` is mandatory
  or small repos lose every path.
- **`SCRIPT_DIR` is resolved before `cd`.** Otherwise a relative invocation
  looks for `taint.py` inside the repo being scanned.
- **`set -o pipefail` in tests.** Piping the scanner into `grep` reports the
  scanner's exit code, not grep's. Capture first, then match.

## Taint analysis

`scripts/taint.py` is intraprocedural on purpose. If you extend it, keep value
semantics: an `IfExp` evaluates to a branch, not to its test, and treating the
whole subtree as tainted turns every hardcoded allowlist into a false positive.
