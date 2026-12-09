# Operations

[Development and Operations Guide](README.md)

GLVD2 runs entirely in GitHub Actions. There's no server to maintain. The repository holds the code, the configuration, and all persistent data.

## Workflows

| Workflow | Trigger | What it does |
| --- | --- | --- |
| Run (`run.yaml`) | 06:00, 10:00, and 14:00 UTC, and manual dispatch | Runs the pipeline with `--publish-level=push` and deploys the website. |
| CVE Triage (`cve-triage.yml`) | Comments on CVE issues, and manual dispatch with an issue number | Runs the triage bot for one issue. |
| Build (`build.yaml`) | Every push and pull request | Builds, tests, and lints, and creates SBOMs of GLVD2. |

## The Run workflow

The job only runs when the workflow is started from `main`. It then:

1. Checks out the target branch with full history, with credentials kept for the push.
2. Restores the submodule Git objects from the Actions cache (key `submodule-git-objects`, path `.git/modules/submodules`). Only the object stores are cached, not the large working trees. A missing cache just means a slower fetch.
3. Runs `go test ./...` and `make build`, so broken code never runs against the data.
4. Runs `./bin/glvd2 --publish-level=push --log-level=info --site-result-file=...` with `GH_TOKEN` set to the job token.
5. Deploys the website if `SITE_DEPLOY_ENABLED` is `true` (see below).
6. If the pipeline succeeded, replaces the submodule object cache.

Runs never overlap. A new run waits until the current one is finished. The job times out after four hours.

**Current state:** The target branch is set by `BRANCH` in `run.yaml`, currently `experiment/poc`. Test runs publish there so the history on `main` stays free of experimental data. That branch's own `config/default.yaml` must have the same `push.branch`, or the run stops right away. The triage bot always reads the configuration from `main` and commits there, so bot decisions don't reach the test runs. Once everything lives on `main`, both use the same branch.

## Publishing

GLVD2 has no database or storage outside the repository. All persistent data lives in Git: the assessments, the audit files, the package-build and SBOM analyses, and the pinned submodule commits. A run updates the submodules and regenerates these files, and publishing turns the result into commits on the target branch. The website is not committed. It is deployed separately.

How far a run publishes is set by `--publish-level`:

| Level | Effect |
| --- | --- |
| `none` (default) | Writes the files only. No commits, no push. Use it for local runs. |
| `commit` | Also creates local commits. Use it to check the commits before pushing. |
| `push` | Also pushes the commits to the target branch. The Run workflow uses this level. |

See [Running the pipeline locally](development.md#running-the-pipeline-locally) for what a local run still changes.

At the `commit` and `push` level, the pipeline commits its output in fixed groups, one commit each, and skips groups without changes.

| Order | Group | Paths | Commit message |
| --- | --- | --- | --- |
| 1 | `submodule-cvelistv5` | `_submodules/cvelistV5` | `data(cvelistv5): update` |
| 2 | `submodule-debian-security-tracker` | `_submodules/debian-security-tracker` | `data(debsectracker): update` |
| 3 | `assessments` | `_data/assessments` | `data(assessments): update` with counts and the baseline trailer |
| 4 | `pkgbuild` | `_data/pkg-build` | `data(pkgbuild): update` |
| 5 | `sbom-analysis` | `_data/sbom-analysis` | `chore: update published SBOM analyses` |
| 6 | `audit` | `_data/audit` | `data(audit): update` |

The last commit of a run also gets the last-commit trailer in the body.

`push` only fast-forwards. If the push or any commit fails, the pipeline soft-resets to the commit it started from. That undoes the local commits but leaves the generated files in place. It doesn't undo anything outside the repository.

Before every run, at every level, the pipeline resets its own paths to `HEAD` and removes untracked files there. That's how a run starts clean after an earlier failure. It also means any manual change to those paths has to be committed, or it's gone. With `push`, the run also refuses to start if anything is staged.

### When the branch moved during a run

The triage bot commits to the same branch the pipeline pushes to. If a bot commit lands while a run is in progress, the push is rejected as non-fast-forward. The run rolls back and fails. Nothing is lost. The next scheduled run starts from the new branch tip, includes the bot's decision, and recomputes everything. Don't force-push, and don't rebase generated output onto the new tip. If you can't wait for the schedule, start the Run workflow manually.

## Website deployment

Website hosting is a private S3 bucket behind CloudFront, managed with OpenTofu in `infra/site/`. Setup, changes, and local validation are described in the [infrastructure README](../../infra/README.md).

The Run job runs in the `site` environment, which only allows `main`. The environment's variables (`SITE_DEPLOY_ENABLED`, `AWS_REGION`, `SITE_AWS_ACCOUNT_ID`, `SITE_AWS_ROLE_ARN`, `SITE_BUCKET`, `SITE_DISTRIBUTION_ID`, `SITE_PUBLIC_URL`) are managed by OpenTofu. AWS credentials come from GitHub OIDC, so no AWS secrets are stored.

1. The run directory is read from the site result file and checked for a non-empty `index.html`.
2. `rclone sync` uploads it to the bucket's `site/` prefix by checksum and deletes files that are no longer part of the site, after the upload.
3. A CloudFront invalidation for `/*` runs, and the job waits for it to complete.
4. The public URL is written to the job summary.

Files are served with `Cache-Control: public, max-age=900, s-maxage=86400`. Browsers can show the old version for up to 15 minutes after a deployment.

The sync isn't atomic, but CloudFront hides most of that. Edge locations cache each file for up to 24 hours, and the invalidation only runs after the sync has finished. While the sync runs, CloudFront keeps serving the old version of every page it has cached. Only pages that aren't cached at the visitor's edge location come straight from the bucket and can already be new. If the sync fails halfway, the invalidation is skipped, and the site stays mostly on the old version with some new pages mixed in until the cache expires or a later run succeeds. Rerunning the complete pipeline fixes it. The bucket isn't versioned, so there's no rollback to an earlier site.

A failed render fails the run after the assessments were already pushed, and nothing is deployed. The partial site stays on the runner and is discarded with it, so nothing is deployed.

### The rendered site

Each render creates a new directory under `site_out_dir`, named `<timestamp>-<random>`. It is self-contained. Copy the whole directory, including `assets/`, and never mix files from different runs. All links are relative, so it works at any URL prefix and needs no server-side logic.

Directories are created with mode `0755` and files with `0644`, minus the umask. After a failed render, the partial output is kept for debugging and logged as not deployable. The footer shows the generation time and the GLVD2 commit that built the site.

## The triage bot

Setting up the GitHub App, its secret, and the repository variables is described in the [triage bot setup guide](../../infra/triage-bot/README.md). The bot is switched on and off with the repository variable `TRIAGE_BOT_ENABLED`.

The workflow runs when a human (not a bot) comments on an issue (not a pull request) that has the `cve` label, a title starting with `CVE-`, and a comment starting with `/`. A comment only wakes the bot. Each run processes all unanswered commands in the issue. Runs for the same issue are queued, and different issues run in parallel.

Each run:

1. Builds the bot from `main`.
2. Creates an App installation token limited to this repository, with contents write, issues write, and organization members read. The private key is only passed to the token action.
3. Runs `glvd2-triagebot process-issue`. It retries transient failures up to three times, five seconds apart, rereading everything before each attempt. API requests time out after 30 seconds, processing after 10 minutes, and the job after 15.

### Recovering a failed run

If a run failed or a reply is missing, rerun it from **Actions > CVE Triage > Run workflow** with the issue number, or:

```bash
gh workflow run cve-triage.yml -f issue_number=42
```

A missing reply doesn't mean the commit failed. The rerun compares the requested state with the assessment and reports already-applied commands as **Already matching** without committing again.

- Don't edit or delete the bot's replies. Their hidden markers record which comments were handled. A damaged marker stops processing, and a deleted one can make old commands apply again.
- Rate limits and permission errors need fixing first. The short retry loop won't get past them.
- Editing assessments by hand is a repair of last resort. Check the issue for unanswered commands before you resume normal processing.

**Known limitation:** Comments are read page by page with REST page offsets. If someone deletes a comment on an earlier page while the bot reads a thread with more than 100 comments, an older command can be skipped and applied later, overwriting a newer decision. This is not fixed yet.

## Data lifecycle

| Data | Lifecycle |
| --- | --- |
| Assessments | Persistent. Hold all human decisions. Their Git history is the audit trail. |
| Package-build analyses | Cache. Committed so later runs don't fetch every recipe again. Reset when `algorithmVersion` changes. |
| SBOM analyses | Cache. One snapshot per release, reused until it's deleted. Not invalidated by code changes. |
| Audit files | Rewritten each run. For diagnosis and review. |
| Submodule pointers | Record which CVE and Debian data a run used. |
| SQLite | Scratch, recreated every run. |
| Rendered sites | One directory per run. Not committed. |

Details and invalidation are in [Data layout](data-layout.md). Don't delete `_data/` as a troubleshooting step. It mixes caches and scratch files with the very valueable human decisions.

## Refreshing SBOM analyses

SBOM analyses are never refreshed automatically. Each release keeps the snapshot from its first run. Refresh a release when:

- its SBOMs were published or replaced after the first analysis. A release analyzed before its SBOMs existed keeps using the package index fallback (logged as `release has zero published SBOM assets, using InRelease fallback`).
- the SBOM extraction code changed. Then refresh every release.

To refresh, delete `_data/sbom-analysis/<release>/` on the target branch and commit and push the deletion (use a PR to do this). The next scheduled or manual run analyzes the release again and commits the new snapshot. Always delete the whole release directory. Deleting single files breaks the checksums and stops the run. An uncommitted deletion is undone at the start of the next run. Details are in [Data layout](data-layout.md#no-automatic-invalidation).

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Run exits with code 0 but did nothing | The configuration didn't load. This is logged as an error, but the exit code stays 0. Check the first log lines. |
| `branch check failed` | The checked-out branch differs from `push.branch` in that branch's config. |
| Clean-index check failed | Something was staged before a `push` run. Use a clean checkout. |
| `env GH_TOKEN is missing`, GitHub 401 or 403, rate limits | `GH_TOKEN` for the pipeline. Push credentials are separate. |
| `SBOM analysis failed` with a threshold error | A release's SBOM set is incomplete or the thresholds are too strict. Fix the upstream assets or the thresholds. Don't lower them just to get past one release. |
| A release uses the package index fallback although SBOMs exist | Its snapshot predates the SBOMs. [Refresh it](#refreshing-sbom-analyses). |
| Release data, SBOM, or recipe fetch errors | The failing source in the logs. Never replace missing evidence with a not-affected decision. |
| Push rejected, remote advanced | Usually a bot commit. The next run picks it up. Don't force-push. |
| Site generation failed after publishing | Assessments were pushed but nothing was deployed. The previous site stays online. Fix and rerun. |
| Site is stale | Check that the Deploy site step ran (`SITE_DEPLOY_ENABLED` is `true`) and succeeded. If it did, your browser may still have the old page cached for up to 15 minutes. Reload without the cache. |
| Escalations only appear in logs | Expected. The deadline reactor only logs until issue creation is implemented. |
| Many `unknown-escalated` results for one package | Check its provenance and if the upstream data is ambiguous. A [provenance override](curation.md#package-build-provenance-overrides) may help, but first try to identify if we can cover this case by a code change in the detection algorithm. |
| `external actor modified program-owned fields` warning | Someone edited pipeline-owned fields directly. The run reverts them. |
| A bot decision doesn't show on the site | Check the bot reply on the issue. Then check that a later run succeeded on the same branch and that its site was deployed. |

You shouldn't need to commit to `_data/` yourself. The pipeline writes and commits everything there, and triage decisions go through the bot. The exceptions are:

- deleting an SBOM snapshot to [refresh it](#refreshing-sbom-analyses).
- migrating the data when its format changes. Only do this together with the developers, as part of the change that introduces the new format.
- repairing assessments by hand as a last resort.

If you find yourself committing there for any other reason, fix the cause in the code or configuration instead.

When you report a problem, include the workflow run URL, the commit the run checked out, the failing stage from the logs, and the CVE, package, and release involved.
