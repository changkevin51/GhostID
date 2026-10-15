#!/bin/sh
# GhostID offline walkthrough for macOS/Linux (POSIX sh).
# Uses the editable files beside this script; no account, token or network.
set -u

usage='usage: sh demo.sh [--exe PATH] [--verify]'
exe=''
verify=0
while [ $# -gt 0 ]; do
  case "$1" in
    --exe)
      [ $# -ge 2 ] || { echo "$usage" >&2; exit 3; }
      exe=$2
      shift 2
      ;;
    --verify) verify=1; shift ;;
    -h|--help) echo "$usage"; exit 0 ;;
    *) echo "$usage" >&2; exit 3 ;;
  esac
done

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || exit 3
if [ -z "$exe" ]; then
  for candidate in "$here/../../bin/ghostid" "$here/../../ghostid"; do
    if [ -f "$candidate" ] && [ -x "$candidate" ]; then exe=$candidate; break; fi
  done
fi
if [ -z "$exe" ] || [ ! -f "$exe" ] || [ ! -x "$exe" ]; then
  echo "ghostid executable not found. From the repository root run 'go build -o bin/ghostid ./cmd/ghostid', run this script inside an unpacked release archive, or pass --exe PATH." >&2
  exit 3
fi
case "$exe" in
  /*) ;;
  *) exe="$PWD/$exe" ;;
esac

cd "$here" || exit 3
role=$(sed -n 's/^[[:space:]]*"roleArn"[[:space:]]*:[[:space:]]*"\([^"]*\)".*$/\1/p' contract.json)
if [ -z "$role" ] || [ "$(printf '%s\n' "$role" | wc -l)" -ne 1 ]; then
  echo "contract.json must contain exactly one roleArn on its own line." >&2
  exit 3
fi

summary=''
mismatch=0
step() {
  number=$1
  expected=$2
  title=$3
  shift 3
  printf '\n=== Step %s. %s\n> ghostid %s\n' "$number" "$title" "$*"
  if "$exe" "$@"; then code=0; else code=$?; fi
  printf '%s\n' "-> exit $code (unmodified example expects $expected)"
  summary="$summary
  step $number: exit $code (expected $expected)  $title"
  if [ "$code" -eq 3 ]; then
    echo "GhostID reported an input or usage error; stopping." >&2
    exit 3
  fi
  [ "$code" -eq "$expected" ] || mismatch=1
}

printf '=== Step 1. Executable: %s\n\n' "$exe"
echo '=== Step 2. Independent approval list (contract.json): only these exact identities are approved'
cat contract.json
echo '=== Step 2. Editable inventory (inventory.json): which repositories and contexts to probe'
cat inventory.json

echo '=== Step 3. Generate candidate identities once (saved as candidates.json, reused by every later step)'
rm -f candidates.json.tmp
if "$exe" generate --inventory inventory.json > candidates.json.tmp; then
  mv candidates.json.tmp candidates.json || exit 3
else
  code=$?
  rm -f candidates.json.tmp
  echo "Generation failed with exit $code; no candidates were written." >&2
  exit 3
fi
cat candidates.json

step 4 0 'Narrow trust: no supplied candidate violates the approval list' \
  check --policy policy-narrow.json --contract contract.json --identities candidates.json --role "$role" --format text
step 5 1 'Broad trust: an unapproved repository is admitted (concrete counterexample)' \
  check --policy policy-broad.json --contract contract.json --identities candidates.json --role "$role" --format text
step 6 1 'Compare narrow -> broad: the change introduces a new violation' \
  diff --before-policy policy-narrow.json --after-policy policy-broad.json --contract contract.json --identities candidates.json --role "$role" --format text
step 7a 0 'Corrected trust: the supplied Deny removes the unapproved identity' \
  check --policy policy-corrected.json --contract contract.json --identities candidates.json --role "$role" --format text
step 7b 0 'Compare broad -> corrected: the violation is resolved' \
  diff --before-policy policy-broad.json --after-policy policy-corrected.json --contract contract.json --identities candidates.json --role "$role" --format text
step 8 0 'Compare broad -> broad: exit 0 means no NEW violation, yet one persistent violation remains' \
  diff --before-policy policy-broad.json --after-policy policy-broad.json --contract contract.json --identities candidates.json --role "$role" --format text
echo "Note: step 5 still reports the broad policy's existing violation; use check, not diff, to judge current compliance."

printf '\nSummary (static, finite-candidate results; not proof of token issuance or AWS access):%s\n' "$summary"
if [ "$mismatch" -ne 0 ]; then
  echo 'Some exits differ from the unmodified example. That is expected after editing the JSON files.'
  [ "$verify" -eq 0 ] || exit 1
fi
exit 0
