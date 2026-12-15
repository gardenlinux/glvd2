# Configuration and commands

[Development and Operations Guide](README.md)

## Configuration file

Both binaries read `config/default.yaml` relative to the working directory, so run them from the repository root. The file must exist. There is no `--config` flag, and YAML values can't be overridden with environment variables. Defaults are also set in `internal/config/config.go`, so a key that is missing from the file still gets a value. The file is validated on load, and any problem stops the program.

Keep credentials out of this file.

### Paths and sources

| Key | Default | Purpose |
| --- | --- | --- |
| `cve_list_v5_sub_repo_path` | `./_submodules/cvelistV5` | CVEListV5 submodule. |
| `deb_sec_tracker_sub_repo_path` | `./_submodules/debian-security-tracker` | Debian Security Tracker submodule. |
| `internal_sqlite_db_path` | `./_data/tmp/internal.sqlite` | Scratch database, recreated every run. |
| `assessments_dir` | `./_data/assessments` | One JSON file per CVE, including human decisions. The bot needs this as a repository-relative path. |
| `audit_dir` | `./_data/audit` | Audit files about mapping and inventories. |
| `pkgbuild_store_dir` | `./_data/pkg-build` | Cached package-build analyses. |
| `sbom_analysis_dir` | `./_data/sbom-analysis` | Cached per-release SBOM analyses. |
| `site_out_dir` | `./_data/site` | Parent directory for rendered sites, one subdirectory per run. |
| `site_base_url` | empty | Optional public base URL the site is served under, for example `https://glvd.example.org`. Used for links back to the site, such as `glvd2-backlink` in VEX files. Must be an absolute `http(s)` URL. Without it, no such links are written. |
| `issue_repository` | `gardenlinux/glvd2` | Optional GitHub repository (`owner/repo`) the triage bot files CVE issues in. Used for `github-issue-url` in VEX files. If empty, no such links are written. |
| `glrd_releases_url` | `https://gardenlinux-glrd.s3.eu-central-1.amazonaws.com/releases-minor.json` | Garden Linux release data. Releases without an end-of-life date, or with one in the future, count as maintained. |

The submodule paths must match `.gitmodules`. The pipeline updates the submodules listed there and only reads from these paths. Moving the assessments directory also moves where the baseline is looked up. See [Data layout](data-layout.md) for what each directory contains.

### SBOM sanity checks

| Key | Default | Purpose |
| --- | --- | --- |
| `sbom_sanity_checks.min_flavors` | `50` | Minimum number of flavors with SBOMs in a release. |
| `sbom_sanity_checks.min_source_packages_per_flavor` | `50` | Minimum source packages in each flavor's SBOM. |
| `sbom_sanity_checks.min_source_packages_per_release` | `100` | Minimum source packages across a release. |

These catch broken or incomplete SBOM sets. A release that fails them stops the run, so a bad upload can't quietly shrink the inventory. All values must be positive. The checks apply to stored analyses as well, so raising a threshold can make an existing snapshot fail. Releases that publish no SBOMs at all skip these checks and fall back to the Debian-style package index.

### Screening

| Key | Default | Purpose |
| --- | --- | --- |
| `screening.escalation_window` | `24h` | How long an `awaiting-debian` CVE waits before it is escalated, counted from `first_seen_at`. A positive Go duration. |

### Git publishing

| Key | Default | Purpose |
| --- | --- | --- |
| `push.remote` | `origin` | Remote the pipeline pushes to. |
| `push.branch` | `main` | Branch the pipeline must be on for `commit` and `push`, and pushes to. The triage bot reads and writes assessments on this branch too. |
| `committer.name`, `committer.email` | empty | Committer identity for pipeline commits. Only used when both are set. Otherwise Git's own configuration applies. |
| `baseline_commit_anchor` | `GLVD2-Baseline: true` | Trailer on the assessments commit, used to find the previous run. |
| `last_commit_of_run_anchor` | `GLVD2-Last-Commit-Of-Run: true` | Trailer on the last commit a run creates. |

Changing `baseline_commit_anchor` makes the next run behave like a first run, because it won't find the previous baseline. The last-commit trailer only marks the end of a run's commits. It doesn't prove the site was rendered, and runs without changes create no commits at all.

### Curation files

These live in `config/` at fixed paths and are described in [Curation](curation.md).

| File | Purpose |
| --- | --- |
| `gl_specific_packages.toml` | Curated CVE-to-Garden-Linux-package mappings. |
| `cpe_filter.toml`, `vendor_product_filter.toml`, `package_id_filter.toml` | Filters for noisy identifiers in the Debian identifier mapping. |
| `pkgbuild_provenance_overrides.toml` | Fixed build provenance for specific source packages. |
| `syft.yaml` | Configuration for SBOMs of GLVD2 itself (`make sbom` and the Build workflow). |

## The glvd2 command

Running `./bin/glvd2` without a subcommand runs the whole pipeline.

| Flag | Default | Effect |
| --- | --- | --- |
| `--publish-level` | `none` | `none` writes files only. `commit` also creates local commits. `push` also pushes them. |
| `--skip-submodule-updates` | `false` | Uses the current submodule contents. Doesn't initialize them, and doesn't stop other network access. |
| `--skip-site-generation` | `false` | Skips rendering. Assessments are still produced and published. |
| `--site-result-file` | empty | After a successful render, writes the run directory and render metrics as JSON to this new file. Can't be combined with `--skip-site-generation`. |
| `--log-level` | `debug` | `error`, `warn`, `info`, `debug`, or `trace`. |

`--site-result-file` must point to a path that doesn't exist yet, in an existing directory outside the site output. The file looks like this:

```json
{
  "out_dir": "/abs/path/_data/site/20261204-093308-3693031859",
  "metrics": { "duration_ns": 0, "html_pages": 0, "html_bytes": 0, "asset_files": 0, "asset_bytes": 0 }
}
```

Read it only after the process exited successfully. Automation should use this file rather than parsing logs or picking the newest directory.

Exit codes are `0` on success, `1` on error, and `130` when interrupted. A second interrupt forces an immediate exit. One exception: if the configuration can't be loaded, the error is logged but the exit code is still `0`.

## The glvd2-triagebot command

```bash
glvd2-triagebot process-issue --issue-number=<n>
```

It only runs inside the CVE Triage workflow and reads its settings from the environment.

| Variable | Purpose |
| --- | --- |
| `GH_TOKEN` | GitHub App installation token. |
| `GITHUB_REPOSITORY` | `owner/repo` of the issue and assessment repository, set by Actions. The owner is also the organization of the security team. |
| `SECURITY_TEAM_SLUG` | Slug of the team whose active members may post commands. |
| `TRIAGE_BOT_USER_ID` | Numeric user ID of the App's bot user. Only its replies are trusted. |

It also reads `push.branch` and `assessments_dir` from `config/default.yaml`.

## Credentials

The pipeline requires `GH_TOKEN` in the environment for GitHub API requests (SBOM discovery and package-build recipes) and fails without it. Locally, a personal token with read access to public repositories is enough.

glvd2 does not use `GH_TOKEN` for Git. With `--publish-level=push` it runs a plain `git push`, which authenticates with the Git credentials already configured for the remote, such as an SSH key or a credential helper. A read-only `GH_TOKEN` therefore does not prevent pushes, unless the credential helper is `gh` and picks the token up from the inherited environment. The publish level is what controls pushing, and its default `none` never pushes.

In the Run workflow both use the job's `GITHUB_TOKEN`. It is passed explicitly as `GH_TOKEN`, and `actions/checkout` with `persist-credentials: true` stores it in the checkout's Git config for the push. The workflow's `contents: write` permission is what allows the push.

The triage bot gets a short-lived token from its GitHub App, and the website deployment uses AWS credentials through GitHub OIDC. Both are described in [Operations](operations.md).
