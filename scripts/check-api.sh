#!/bin/sh
# Golden gate for the root module's exported API surface.
#
# Usage: scripts/check-api.sh [--update]
#
# The golden file api/root.txt holds compact exported Go declarations from
# `go doc -all .` (constants, vars, functions, methods, types, and struct
# fields, without doc-comment prose). Committing a regenerated file is how an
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

# Extract compact exported declarations (no doc-comment prose) so docstring
# edits don't churn the golden file while every exported symbol/type/field/
# method signature change is still caught.
normalize() {
  awk '
    /^(const|var|func|type) / {
      print
      if (/\($/ || /\{$/) inblock = 1
      next
    }
    inblock {
      if (/^\)/ || /^\}/) {
        print
        inblock = 0
        next
      }
      if (/^[ \t]*\/\// || /^[ \t]*$/) next
      sub(/[ \t]*\/\/.*$/, "")
      print
    }
  '
}

actual=${TMPDIR:-/tmp}/go-pe-check-api.$$.out
rendered=${TMPDIR:-/tmp}/go-pe-check-api.$$.doc
trap 'rm -f "$actual" "$rendered"' EXIT HUP INT TERM

# `go doc` heads a pipeline, so its exit status is lost, and a redirected write
# truncates its target before it runs. Render to temp files so a failing or
# empty `go doc` never leaves an empty golden file behind.
render() {
  go doc -all . > "$rendered" || return 1
  normalize < "$rendered" > "$actual" || return 1
  [ -s "$actual" ] || { printf '%s: go doc produced no output\n' "$0" >&2; return 1; }
}

if [ "$mode" = update ]; then
  mkdir -p api
  render || exit 1
  mv "$actual" "$golden"
  printf 'wrote %s\n' "$golden"
  exit 0
fi

if [ ! -f "$golden" ]; then
  printf '%s: missing %s: run %s --update\n' "$0" "$golden" "$0" >&2
  exit 1
fi

render || exit 1

if cmp -s "$golden" "$actual"; then
  printf 'exported API matches %s\n' "$golden"
  exit 0
fi

printf '%s: exported API or its doc comments differ from %s\n' "$0" "$golden" >&2
printf 'If this change is intended, run %s --update and commit %s.\n' "$0" "$golden" >&2
diff -u "$golden" "$actual" || true
exit 1
