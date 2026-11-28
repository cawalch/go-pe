#!/usr/bin/env bash
# Run every fuzz target in the module with a bounded budget.
#
# Usage: fuzz-smoke.sh [fuzztime]   # default 10s
#
# Discovery keeps the target list from drifting: -list accepts several packages,
# -fuzz takes one, so each pair is run per package. Keep the per-target budget
# small enough that the whole loop fits the CI job's 10-minute timeout.
set -uo pipefail

fuzztime=${1:-10s}

pkgs=$(go list ./...) || exit 1
raw=""
while read -r pkg; do
  out=$(go test -run '^$' -list '^Fuzz' "$pkg") || { echo "$out" >&2; exit 1; }
  found=$(printf '%s\n' "$out" | awk -v pkg="$pkg" '/^Fuzz/{print pkg " " $1}')
  [ -n "$found" ] && raw="${raw}${found}"$'\n'
done <<< "$pkgs"
targets=$(printf '%s' "$raw" | sort -u)
test -n "$targets" || { echo "no fuzz targets discovered" >&2; exit 1; }
echo "discovered $(printf '%s\n' "$targets" | wc -l | tr -d ' ') fuzz targets"

# A -fuzz regex that matches nothing warns and exits 0, so treat that as failure.
while read -r pkg target; do
  echo "fuzzing ${target} in ${pkg}"
  out=$(go test -run '^$' -fuzz "^${target}$" -fuzztime="${fuzztime}" -parallel=2 -count=1 "$pkg" 2>&1) ||
    { echo "$out" >&2; exit 1; }
  case "$out" in
    *"no fuzz tests to fuzz"*)
      echo "target ${target} did not run in ${pkg}" >&2
      exit 1
      ;;
  esac
done <<< "$targets"
