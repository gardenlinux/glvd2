# Development

[Development and Operations Guide](README.md)

## Setup

Requirements:

- git, make, and [mise](https://mise.jdx.dev/). mise installs Go and the other tools listed in `mise.toml`.
- A clone with full commit history. The pipeline finds its previous run by searching commit messages, which a shallow clone may not contain.
- Preferably a blobless clone. The pipeline commits large changes to `_data` on every run, so a regular clone downloads every historical version of those files. With `--filter=blob:none`, Git fetches all commits and trees but only the file contents of the checked-out `HEAD`. Older blobs are fetched on demand, for example by `git log -p` or `git blame`.
- For full pipeline runs, network access, a GitHub token, and plenty of disk space. The CVE corpus alone is large, and each rendered site has hundreds of thousands of files, so watch inodes as well as space.

```bash
git clone --filter=blob:none https://github.com/gardenlinux/glvd2.git
cd glvd2
mise install    # Go, golangci-lint, sqlc, migrate, gotestsum, taplo, OpenTofu, rclone, ...
make build      # builds bin/glvd2
make build-triagebot   # builds bin/glvd2-triagebot, only needed when working on the bot
make test
./bin/glvd2 --help
```

Always run `glvd2` from the repository root. It reads `config/default.yaml` relative to the working directory, even for `--help`.

If the mise tools aren't on your `PATH`, activate mise in your shell or prefix commands with `mise exec --`.

Don't initialize the submodules yourself, and don't clone with `--recurse-submodules`. A normal pipeline run initializes them as blobless clones and updates them.

## Checks

```bash
make fmt        # format Go (golangci-lint fmt) and TOML (taplo)
make lint       # golangci-lint with .golangci.yaml
make test       # go test via gotestsum, test cache cleared first
```

Before you merge, also run:

```bash
go build ./...
go vet ./...
go test -race ./...
```

The Build workflow builds, tests, and lints every push and pull request, and creates SBOMs of GLVD2 itself. `make test-coverage-html` writes `coverage.out` and opens an HTML coverage report.

The infrastructure has its own checks that don't need credentials. See the [infrastructure README](../../infra/README.md#local-validation).

## Running the pipeline locally

Run the pipeline in the clone you develop in. Read this section first.

```bash
export GH_TOKEN=...   # a GitHub token, see Configuration > Credentials
./bin/glvd2
```

`--publish-level` defaults to `none`, which is what you want for development. Use `commit` only in special cases, for example when you work on the publishing logic itself. Never use `push` for development. Pushing is the job of the Run workflow.

`--log-level` defaults to `debug`, which is verbose but useful while developing. Use `--log-level=info` for a quieter run, or `trace` for even more detail.

Things to know before you run it:

- **Your code changes are safe.** A run never touches uncommitted changes outside the paths it owns, such as code, docs, and `config/`. You can keep developing, rebuilding, and rerunning in the same clone.
- **Owned paths are reset first, at every publish level.** On startup, the pipeline restores everything it owns (`_data/assessments`, `_data/audit`, `_data/pkg-build`, `_data/sbom-analysis`, and both submodules) to `HEAD` and removes untracked files there. Uncommitted changes in those paths are lost, so commit them first. This includes deletions. For example, to [analyze a release again](operations.md#refreshing-sbom-analyses), delete `_data/sbom-analysis/<release>/` and commit the deletion before the run, or the run restores it. See [Operations](operations.md#publishing) for how the reset works in production.
- **`none` still writes.** It only skips Git commits and pushes. The run still regenerates SQLite, updates the submodules, writes assessments, audit files, and analyses, and renders a site.
- **It's not offline, but it mostly reuses the checkout.** It always fetches the list of maintained Garden Linux releases. SBOM analyses in `_data/sbom-analysis` and package build analyses in `_data/pkg-build` are reused from the checkout. SBOMs and package build recipes are only fetched from GitHub for releases and package versions that aren't there yet. This holds even with `--skip-submodule-updates`.

Faster repeat runs:

```bash
./bin/glvd2 --skip-submodule-updates --skip-site-generation
```

`--skip-submodule-updates` reuses the current submodule contents. It only works once they've been initialized. `--skip-site-generation` skips rendering, which saves also time and files when you only work on assessment logic.

All flags are listed in [Configuration and commands](configuration.md#the-glvd2-command).

### Looking at a rendered site

Each run writes a new directory under `_data/site/`. The run logs its path as `site generated` with `outDir`.

On your own machine, open `_data/site/<run>/index.html` directly in the browser. The site needs no server, since every link points to an explicit `index.html` and nothing is fetched at runtime.

On a remote machine or VM, serve one run directory, for example:

```bash
python3 -m http.server 8000 --bind 127.0.0.1 --directory '_data/site/<run>'
```

Or with [Caddy](https://caddyserver.com/), if you have it installed:

```bash
caddy file-server --listen 127.0.0.1:8000 --root '_data/site/<run>'
```

Without installing it, `mise exec caddy@latest -- caddy file-server ...` runs it through mise.

Both bind to `127.0.0.1`, so forward the port to your machine, for example with `ssh -L 8000:127.0.0.1:8000 <vm>`, and open `http://127.0.0.1:8000/`.

Links inside the site are relative, so you can also serve `_data/site/` itself and open `http://127.0.0.1:8000/<run>/`.

## Database changes

SQLite is a scratch database. It's recreated on every run and never holds anything that must survive. The Go code in `internal/repository/` is generated by `sqlc`. Don't edit it by hand.

1. If the schema changes, create a migration with `make db_migrate_create`.
2. Edit the SQL in `internal/db/migrations/` and `internal/db/queries/`.
3. Run `make db_code_generate` and commit the generated code with your change.
4. Run the tests.

`make db_migrate_up` and `make db_migrate_down` work on `_data/tmp/internal.sqlite` regardless of the YAML config. The pipeline migrates its own database on every run.

## Conventions

Code:

- Follow [Effective Go](https://go.dev/doc/effective_go) and the [Google Go Style Guide](https://google.github.io/styleguide/go/).
- Pass `context.Context` first to anything that does I/O or may block.
- Handle every error, and wrap it with context (`fmt.Errorf("doing X: %w", err)`). Use `errors.Is` and `errors.As`, never string comparison. Don't `panic` in library code.
- Log with `log/slog` only.
- Define interfaces where they're used, and keep them small.
- Avoid global state and `init()`. Inject dependencies.
- Don't add dependencies without a team agreement on them first. Use `go get` and `go mod tidy`, never hand-edit `go.mod` or `go.sum`.

Tests:

- Use the standard `testing` package. testify's `assert` and `require` are fine.
- Prefer table-driven tests. Only use `t.Run` when there is real shared logic.
- Write black-box tests in a `<pkg>_test` package. Use white-box tests only where the internals can't be tested reasonably through the public API.

git:

- Work on a feature branch.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`). The pipeline's own commits use `data(...)`, and the bot's use `triage(...)`.

## Adding things

- **A new pipeline stage.** Wire it in `cmd/glvd2/pipeline.go`. Keep the logic in an `internal/` package with its own tests.
- **A new automated decision.** Add a reason to `internal/assessment/record.go`. The status is always derived from the reason. Then add its explanation for the site in `internal/presentation`.
- **A new reaction to assessment changes.** Implement `assessment.Reactor` (see [Architecture](architecture.md#reactors)) and register it in `buildAssessmentService`.
- **A new website page or column.** Follow the rules in [Architecture](architecture.md#the-website).
