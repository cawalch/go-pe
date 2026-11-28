# Contributing to go-pe

Keep changes focused on the standalone PE parser. Include regression tests for
behavior changes and benchmarks for changes to parsing or address lookup.

## Scope a change

Before adding an analysis feature, assess existing Go libraries for suitable
implementations. Consider their APIs, dependencies, licenses, input validation,
resource use, and performance on comparable workloads. Use standard-library
primitives where they meet the requirements.

Keep scanner schemas, rule semantics, and scan lifecycle management in consuming
projects. If a feature adds expensive parsing, define its work limits and
cancellation behavior for general library callers.

## Write documentation

Follow the [Google developer documentation style guide](https://developers.google.com/style/)
for the README, repository documentation, and prose in code comments. Follow
[Go doc comment conventions](https://go.dev/doc/comment) for API comments and
`gofmt` for Go code, including code samples.

- Write direct sentences in active voice. Address the reader as “you” in instructions.
- Use familiar words, sentence-case headings, and consistent technical terms.
- Define abbreviations on first use when readers might not know them.
- Put conditions before instructions. Use numbered lists for ordered steps.
- Introduce code samples and commands. Provide runnable examples or identify
  omitted context, and verify the examples you change.
- Describe implemented behavior and relevant limits. Avoid promotional claims,
  unsupported guarantees, and promises about future features.
- Start exported API comments with the identifier's name. Link related symbols
  with Go doc links, such as `[New]`.

## Validate a change

From the repository root, run the definition of done:

```sh
./scripts/verify.sh
```

It runs formatting, `go fix -diff`, `go vet`, `golangci-lint`, the race and
32-bit test runs, the Windows cross-build, the exported-API gate, and the
lint and test steps of the comparison module. It stops at the first failure and
names the step. CI runs the same steps, so nothing else defines done. To
iterate on one step, name it, such as `./scripts/verify.sh test`. When the
`fmt` step fails, run `gofmt -w .` and run the script again.

The `api` step compares `go doc -all .` with the committed `api/root.txt`. When
you add, remove, or reword exported API, update the docstrings, examples, and
`docs/`, then refresh the golden file and commit it with the change:

```sh
./scripts/check-api.sh --update
```

The `fix` and `api` steps assume the stable toolchain, because `go fix` ships a
different fixer set per Go release and `go doc` rendering can change with it.
The `test386` step needs a host that supports `GOARCH=386`; on other hosts it
announces a skip, and CI runs it on `ubuntu-latest`.

For parser or reader changes, run the applicable fuzz target:

```sh
go test -run '^$' -fuzz '^FuzzNew$' -fuzztime=30s -parallel=2
go test -run '^$' -fuzz '^FuzzSafeReader$' -fuzztime=30s -parallel=2
go test -run '^$' -fuzz '^FuzzImports$' -fuzztime=30s -parallel=2
go test -run '^$' -fuzz '^FuzzExports$' -fuzztime=30s -parallel=2
```

The tests compare PE32 and PE32+ headers, sections, and ordinary named imports
with `debug/pe`. The import comparison uses synthetic files and PE fixtures in
the Go toolchain. Separate tests cover ordinal imports, lookup-table fallback,
section bounds, resource limits, and malformed import records. The tests
also cover truncation, directory bounds, COFF strings, arithmetic overflow,
address mapping, and concurrent reads. Export tests cover aliases, ordinal-only entries, unused slots, forwarders,
header and section mapping, truncation, arithmetic overflow, and resource limits.
The optional module in `benchmarks/exports` compares ordinary export records
with pinned versions of saferwall/pe and Binject/debug.
These comparisons and bounded fuzz runs
don't establish full format compatibility or prove that all inputs are safe.

## Measure performance

To collect timing and allocation samples, run the benchmarks:

```sh
go test -run '^$' -bench . -benchmem -count=5
```

Record the Go version, CPU, workload, and raw results. Benchmarks cover parsing
1, 8, 96, and 256 sections, rejecting non-PE input, and translating addresses.
Import benchmarks measure repeated parsing from a header snapshot, an absent
directory, and rejection at the total symbol limit. Separate `debug/pe`
comparisons measure header parsing and headers with named imports. The libraries
return different representations and perform different checks, so these results
don't establish overall performance superiority.

Export benchmarks measure repeated parsing from an existing header snapshot,
absent directories, and rejection at the address-slot limit. For comparisons
that include headers and exports, follow the commands in
[Export parser comparisons](benchmarks/exports/README.md). That separate module
has third-party dependencies; it doesn't add dependencies to the parser module.

## Review dependencies and workflows

Run the optional comparison module separately; root `./...` does not include it:

```sh
(cd benchmarks/exports && go test -race ./... && go vet ./...)
go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
govulncheck -test ./...
(cd benchmarks/exports && govulncheck -test ./...)
```

The root module has no third-party dependencies, but Go standard-library
vulnerabilities still matter. CI checks both modules on every push and pull
request and weekly after the workflow reaches the default branch. Review
reachable vulnerability findings; a clean scan is not a security guarantee.
Update the pinned checker version here and in CI together.

Dependabot proposes weekly Go module and action updates. Review them before
merging. The generated lockfile pins action dependencies to verified full commit
SHAs; workflow files use the version references generated by the tool. Regenerate
`.github/workflows/actions.lock` with the official `gh actions-lock` extension
when changing workflows or actions; do not edit the generated file manually.
Run `gh actions-lock --verify` to verify upstream pins and lockfile coverage.
See [workflow dependency lockfiles](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles).

Pull requests run with read-only permissions and no persisted checkout
credentials. Do not execute untrusted pull-request code through
`pull_request_target`, pass secrets to contribution checks, or add automatic
merge or release steps. Review workflow changes before approving fork runs.
Use GitHub-hosted runners for untrusted contributions.

Report suspected vulnerabilities through the [security policy](SECURITY.md).
For versioning and maintainer release steps, see the [release guide](docs/releases.md).
