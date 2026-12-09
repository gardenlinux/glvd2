# Development and Operations Guide

This guide is for the people who build and run GLVD2. Development and operations are closely tied: the same repository holds the code, the configuration, and the data the pipeline produces, and GitHub Actions runs both the pipeline and the triage bot against it.

If you want to investigate CVEs or record decisions, read the [User Guide](../user-guide/README.md) instead.

GLVD2 is in its proof-of-concept phase. Generated data isn't kept stable between iterations, and no migrations are provided when formats or layouts change.

## What GLVD2 consists of

| Part | What it does | Where |
| --- | --- | --- |
| `glvd2` | The pipeline. Ingests CVE and Debian data, screens and assesses every CVE, commits the results, and renders the website. | `cmd/glvd2/` |
| `glvd2-triagebot` | Applies triage commands from GitHub issues to assessments. | `cmd/triagebot/` |
| Run workflow | Runs the pipeline on a schedule and deploys the website. | `.github/workflows/run.yaml` |
| CVE Triage workflow | Runs the triage bot when someone comments in a CVE issue. | `.github/workflows/cve-triage.yml` |
| Build workflow | Builds, tests, and lints every push and pull request. | `.github/workflows/build.yaml` |
| Infrastructure | S3 and CloudFront hosting for the website, and the triage bot's GitHub App. | `infra/` |

## Quick start

See [Development > Setup](development.md#setup) for how to clone, build, and run GLVD2.

Running the full pipeline locally is covered in [Development](development.md#running-the-pipeline-locally). It needs a GitHub token, network access, and disk space.

## Pages in this guide

- [Development](development.md) covers setup, checks, coding conventions, and database changes.
- [Architecture](architecture.md) explains the pipeline stages, the assessment record, how human decisions are preserved, and where to find things in the code.
- [Configuration and commands](configuration.md) is the reference for `config/default.yaml`, the CLI flags, and credentials.
- [Curation](curation.md) explains the hand-maintained TOML files that shape matching and assessment.
- [Operations](operations.md) covers the workflows, publishing, website deployment, the triage bot, and troubleshooting.
- [Data layout](data-layout.md) describes what lives under `_data/` and `_submodules/`.
