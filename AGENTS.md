# Working on waxseal

Read `ARCHITECTURE.md` first. The layering rules there are enforced by
lint and by `scripts/dod.sh`; a change that violates them will not pass CI.

## Commands

```sh
go build ./... && go vet ./... && go test ./...      # unit tests
golangci-lint run ./...                               # lint incl. layering rules
./scripts/dod.sh                                      # the grep-based rules
mkdir -p docs/cli && go run ./cmd/waxseal docs docs/cli   # regenerate the command reference
go test ./internal/cli -run 'TestHelpGolden|TestDryRunJSONGolden' -update   # accept surface changes (review the diff)
KUBECONFIG="${WAXSEAL_E2E_KUBECONFIG:?dedicated kubeconfig required}" go test -tags e2e ./tests/e2e/ # isolated kind; see README, Preparing a release
```

## Rules

- `internal/cli` contains no domain logic: it resolves inputs, calls
  `ops`, renders a `ui.Result`. New behaviour goes in `internal/ops` with
  a test against the fakes.
- `ops` never prints, prompts, reads flags or the environment, or
  branches on interactivity.
- All prompts and output go through `internal/ui`; all file writes
  through `internal/repo`; all subprocesses through `internal/proc`.
- Every command can be driven entirely by flags. An input without a
  default fails non-interactively with an error naming the flag. Secret
  values never come from argv.
- A new command needs a `--help` golden (the test tells you) and, if it
  mutates, a `--dry-run -o json` golden. Regenerate `docs/cli`.
- Never put a secret value in a result struct, a `Change`, a log line or
  an error message.
- Metadata and config are read and written through the same struct tags.
  Do not hand-build YAML.

## Releases

Feature PRs go into `rc` and carry no version bump. Before a release, one PR
into `rc` bumps `internal/version/version.go` (breaking CLI changes bump the
minor while below 1.0); then `sugar release shermanhuman/waxseal --version
X.Y.Z` (the bumped version) cuts it. A hotfix carries its own bump, as a PR
into `hotfix`. Once the owner merges the release or hotfix PR into `main`,
Sugarhouse tags it, which starts `release.yml`. Never run `go run
./scripts/release`: it bumps, commits and tags the current checkout. See
[Preparing a release](README.md#preparing-a-release).
