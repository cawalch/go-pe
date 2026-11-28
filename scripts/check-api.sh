#!/bin/sh
# Golden gate for the root module's exported API surface.
#
# Usage: scripts/check-api.sh [--update]
#
# The golden file api/root.txt holds `go doc -all .`, so it covers every
# exported symbol and its doc comment. Committing a regenerated file is how an
# API change gets announced; see CONTRIBUTING.md ("Validate a change").
set -eu

cd -- "$(dirname -- "$0")/.." || exit 1

golden=api/root.txt

case "${1:-}" in
  '') mode=check ;;
  --update) mode=update ;;
  *)
    printf 'usage: %s [--update]\n' "$0" >&2
    exit 2
    ;;
esac

# Drop the blank line `go doc` writes at the end, so the golden file stays
# byte-stable and holds no trailing whitespace.
normalize() {
  awk '{
    if (length($0)) {
      while (n > 0) { print ""; n = n - 1 }
      n = 0
      print
      next
    }
    n++
  }'
}

if [ "$mode" = update ]; then
  mkdir -p api
  go doc -all . | normalize > "$golden"
  printf 'wrote %s\n' "$golden"
  exit 0
fi

if [ ! -f "$golden" ]; then
  printf '%s: missing %s: run %s --update\n' "$0" "$golden" "$0" >&2
  exit 1
fi

actual=${TMPDIR:-/tmp}/go-pe-check-api.$$
trap 'rm -f "$actual"' EXIT HUP INT TERM
go doc -all . | normalize > "$actual"

if cmp -s "$golden" "$actual"; then
  printf 'exported API matches %s\n' "$golden"
  exit 0
fi

printf '%s: exported API or its doc comments differ from %s\n' "$0" "$golden" >&2
printf 'If this change is intended, run %s --update and commit %s.\n' "$0" "$golden" >&2
diff -u "$golden" "$actual" || true
exit 1
