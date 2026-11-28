#!/bin/sh
# Definition of done for go-pe: every gate a change must pass, in one command.
#
# Usage: scripts/verify.sh [step ...]   # default: every step, in order
#
# Steps: fmt fix vet lint test test386 build_windows api exports_lint
# exports_test. CI names these steps instead of repeating the commands, so keep
# them here only (.github/workflows/ci.yml).
#
# Run on the stable toolchain: `go fix` ships a different fixer set per Go
# release, so the fix step is gated on stable in CI.
set -eu

cd -- "$(dirname -- "$0")/.." || exit 1

ALL_STEPS='fmt fix vet lint test test386 build_windows api exports_lint exports_test'

# Step names match their function names, step_<name>, so the loop can name the
# step that failed.
step_fmt() {
  # A step runs under `if ! fn`, which suspends set -e, so a gofmt parse error
  # (exit 2, empty output) has to be turned into a failing step here.
  unformatted=$(gofmt -l .) || return 1
  if [ -n "$unformatted" ]; then
    printf '%s\n' "$unformatted" >&2
    printf 'run: gofmt -w .\n' >&2
    return 1
  fi
}
step_fix() { go fix -diff ./...; }
step_vet() { go vet ./...; }
step_lint() { golangci-lint run ./...; }
step_test() { go test -race -cover ./...; }
step_test386() {
  # 32-bit arithmetic only runs where the host can build and run 386 tests, and
  # darwin has no 386 port. Ask the toolchain which pairs exist, announce a
  # skip instead of a pass, and fail if the pair list itself is unavailable.
  pair=$(go env GOOS)/386
  pairs=$(go tool dist list) || return 1
  list=$(printf '%s ' "$pairs" | tr '\n' ' ')
  case " $list " in
    *" $pair "*) GOARCH=386 go test ./... ;;
    *) printf 'skip: %s is not supported here; CI runs this step on linux\n' "$pair" >&2 ;;
  esac
}
step_build_windows() { GOOS=windows GOARCH=amd64 go build ./...; }
step_api() { ./scripts/check-api.sh; }
step_exports_lint() { (cd benchmarks/exports && golangci-lint run -c .golangci.yml ./...); }
step_exports_test() { (cd benchmarks/exports && go test -race ./...); }

if [ "$#" -eq 0 ]; then
  # Word-splitting is intended: ALL_STEPS is a fixed list of step names.
  set -- $ALL_STEPS
fi

for name in "$@"; do
  fn=step_$name
  if ! command -v "$fn" >/dev/null 2>&1; then
    printf '%s: unknown step: %s\n' "$0" "$name" >&2
    printf 'steps: %s\n' "$ALL_STEPS" >&2
    exit 2
  fi
  printf '==> %s\n' "$name"
  if ! "$fn"; then
    printf '%s: step %s failed\n' "$0" "$name" >&2
    exit 1
  fi
done
