# Architecture

[Development and Operations Guide](README.md)

GLVD2 is one batch pipeline plus a small bot. The pipeline rebuilds its view of the world on every run and stores the result as one JSON file per CVE. Humans change those files only through the bot, which only touches the manual fields. The Go doc comments are the detailed reference. This page is the map.

## Inputs

| Input | Used for | Fetched from |
| --- | --- | --- |
| CVEListV5 | CVE records, identifiers, upstream version data | Git submodule `_submodules/cvelistV5` |
| Debian Security Tracker | Debian package assignments and verdicts | Git submodule `_submodules/debian-security-tracker` |
| Garden Linux release data (GLRD) | The list of maintained releases | `glrd_releases_url` |
| Published SBOMs | Shipped source packages and versions, flavors, embedded components | GitHub releases of `gardenlinux/gardenlinux` |
| Package build repositories | Build provenance and CVE patches | Garden Linux package repositories on GitHub |
| Curation files | Hand-maintained mappings, filters, and overrides | `config/*.toml`, see [Curation](curation.md) |

## Pipeline stages

`cmd/glvd2/pipeline.go` wires everything together. A run goes through these stages in order and stops at the first error.

1. **Preconditions.** For `commit` and `push`, check that the configured branch is checked out. At every level, reset the owned paths to `HEAD`. For `push`, check that nothing else is staged.
2. **Database.** Delete and recreate SQLite and apply the migrations.
3. **Submodules.** Initialize them and update them to the latest upstream commit, unless `--skip-submodule-updates` is set.
4. **Debian ingestion.** Load the Security Tracker data into SQLite.
5. **Identifier mapping.** Collect each CVE's identifiers (CPEs, vendor/product pairs, package IDs, PURLs) and correlate them with Debian's historic package assignments. The identifier filters apply here. The result drives package suggestions and is written to the audit files.
6. **Release inventory.** Fetch the maintained releases. For each, load or create its SBOM analysis, then build four indexes from all releases together: the shipped package inventory, the embedded-component mapping, the shipped versions per release, and the flavor membership. These are written to the audit files.
7. **Assessor setup.** Load the provenance overrides, prepare the package-build store, and index the Debian verdicts.
8. **CVE loop.** Stream every CVE record from CVEListV5. For each one:
   1. Screen it for relevance.
   2. Load and validate the stored manual screening decision, then derive the effective screening.
   3. If the effective relevance is relevant, assess the effective targets in each maintained release.
   4. Merge the result into the stored assessment, diff it against the previous run, run the reactors, and save it if anything changed.
9. **Publishing.** Commit the changed artifact groups and push them, depending on `--publish-level`.
10. **Website.** Render the site from the final assessments, unless `--skip-site-generation` is set, and optionally write the site result file.

Publishing happens before rendering, so a run can push assessments and then fail while rendering.

## Screening

`internal/screening` decides relevance with a pure function over prepared inputs. The order is: upstream rejection, curated Garden Linux mapping (`internal/glmap`), embedded component mapping from SBOMs (`internal/gardenlinux/vendormap`), Debian assignment checked against the shipped inventory, Debian `NOT-FOR-US`, and finally waiting for Debian. The user guide lists the [reasons and their meaning](../user-guide/assessments.md#how-screening-decides).

Automatic screening (`screening.auto`) stores a reason, the matched source package PURLs, and Debian's verdict (`debian`). The status is always derived from the reason. The Debian verdict holds `not_for_us` and all Debian-assigned packages, independent of the inventory. It is recorded even when an earlier rule decides, so disagreement with Debian stays visible.

`Screening.Effective()` combines `screening.auto` and `screening.manual` into the result the pipeline acts on: relevance, its source, the assessment targets, the assessment route, and the superseded matches. It is written to the JSON as `screening.effective`, like `composite` for releases, and ignored when reading. `Screening.Disagreements()` lists how a manual decision contradicts the inventory-independent evidence, `status` for its relevance and `packages` for its assigned packages. It is written to the JSON as `screening.disagreements` when not empty and also ignored when reading. A stored manual decision that fails `ManualScreening.Validate()`, such as a relevant decision without packages, aborts the run.

`internal/pkgsuggest` ranks candidate Debian packages for a CVE from its identifiers. The suggestions are advisory only and never change a decision. Today, only the escalation log uses them.

## Affectedness

For a relevant CVE, `internal/releasestatus` looks up the shipped version of every assessment target in every maintained release and asks `internal/affectedness` for a result. Packages a release doesn't ship are left out.

The targets come from the effective screening. Normally they're the screening matches. A manual relevant decision replaces them with `pkg:deb/gardenlinux/<name>` identities for the assigned names. The route follows the targets. Only automatic vendored matches take the embedded-component path, and assigned packages are always direct source packages. Assignments never create shipment: releases and versions come only from the shipped version index.

A manual package override only counts where the release has an automatic entry for that package, in either the `debian` or `gardenlinux` namespace (`ReleaseDecision.ActiveOverrides()`). Overrides without one stay stored but are inactive, so a superseded package or a package the release doesn't ship never affects a result. Historical releases keep their retained automatic entries and are never reinterpreted against the current screening or inventory.

The resolver works through the sources in a fixed order.

1. **Build fix evidence** from `internal/gardenlinux/pkgbuild`. A CVE-named patch in an applied quilt series makes the package fixed, whatever its lineage.
2. **Provenance.** `unknown` stops here with an undecided result.
3. **Debian verdict** for the `taken-from-testing` and `patched-from-debian` lineages, from the Security Tracker's sid entries. Not-affected, affected without a fix, and a fixed version are all decisive. Only an undecided Debian verdict falls through.
4. **Upstream version data** from the CVE record, for upstream builds and undecided Debian cases. GLVD2 reads the CNA container first, then the ADP containers, preferring `cpeApplicability` over `affected` versions. It understands simple ranges and kernel-style branch ranges. Anything it can't attribute or interpret safely (several products, negations, AND conditions, several Debian packages for one CVE) is undecided.

`releasestatus` then turns the resolver result into a reason. A version range is evaluated against the shipped version. If the version can't be ordered, the result is `unknown-escalated`. Embedded-component matches skip the resolver and are always `unknown-escalated` for now.

Package-build analyses are cached in `_data/pkg-build/` and reused for the same package version. SBOM analyses are cached per release in `_data/sbom-analysis/`. See [Data layout](data-layout.md) for how both are invalidated.

## The assessment record

Each CVE is stored as `_data/assessments/<year>/<n>xxx/<CVE-ID>.json`, using the same bucketing as CVEListV5. The type is `assessment.Record` in `internal/assessment/record.go`.

```json
{
  "id": "CVE-2024-3651",
  "upstream": { "description": "...", "published_at": "...", "state": "PUBLISHED" },
  "screening": {
    "auto": {
      "status": "relevant",
      "reason": "affects-debian-package",
      "matched": ["pkg:deb/debian/python-idna"],
      "debian": { "packages": ["pkg:deb/debian/python-idna"] }
    },
    "manual": { "status": "relevant", "packages": ["python-idna"], "justification": "..." },
    "effective": {
      "status": "relevant",
      "source": "manual",
      "targets": ["pkg:deb/gardenlinux/python-idna"],
      "route": "direct"
    }
  },
  "meta": { "issue_number": 42, "first_seen_at": "...", "screening_review": { "manual": "...", "acknowledged": "...", "escalated": "..." } },
  "releases": {
    "1877.30": {
      "auto": { "packages": { "pkg:deb/debian/python-idna": { "reason": "version-fixed", "...": "..." } } },
      "manual": { "packages": { "pkg:deb/debian/python-idna": { "status": "fixed", "justification": "..." } } },
      "composite": { "status": "fixed", "reason": "version-fixed" }
    }
  }
}
```

Every `status` field and the `effective` and `composite` blocks are derived when writing and ignored when reading. The reasons and the manual statuses are the stored truth.

### Who owns which field

Merge behavior comes from `merge:"..."` struct tags, so the rules live next to the fields.

| Field | Owner | On each run |
| --- | --- | --- |
| `id` | Key | Never changes. |
| `upstream` | Pipeline | Replaced with the new result. |
| `screening.auto` | Pipeline | Replaced with the new result. |
| `screening.manual` | Humans, via the bot | Kept as is. |
| `meta` | Set once | Kept. `first_seen_at` is set when GLVD2 first sees the CVE. The bot sets `issue_number`. The disagreement reactor sets `screening_review`. |
| `releases` | Per release | Releases missing from the new result are kept, so historical results stay. |
| `releases.*.auto` | Pipeline | Replaced with the new result. |
| `releases.*.manual` | Humans, via the bot | Kept as is. |

If someone edits a pipeline-owned field directly, the next run logs a warning and overwrites it. Human input belongs in the manual fields, and it should get there through the bot.

### Baseline and change detection

The last pipeline commit of the assessments group carries the `baseline_commit_anchor` trailer. At startup, GLVD2 finds the newest commit with that trailer and lists the assessment files changed since then, for example by bot commits. Only those files are loaded from Git history. All others are read from disk. Each record is then diffed against its baseline version, and the diff drives the reactors. If no anchored commit exists, the run is treated as the first one.

### Reactors

Reactors (`internal/reactor`) are side effects that run per record after the diff.

| Reactor | Runs | Does |
| --- | --- | --- |
| `Log` | When the record changed | Logs the field-level diff. |
| `DebianVerdictDeadline` | Every run | When a CVE has been `awaiting-debian` longer than `screening.escalation_window` and has no manual relevance, logs `would escalate undecided CVE to human triage (stub)` with package suggestions. |
| `ScreeningDisagreement` | When the record changed | Tracks in `meta.screening_review` a fingerprint of the manual decision, of the inventory-independent evidence it was made against (`acknowledged`), and of the escalated evidence (`escalated`). A new or changed manual decision acknowledges the baseline's evidence, which is what the maintainer edited, and resolves an open review. When the evidence later differs from the acknowledged one and the effective screening flags a disagreement, it logs `would escalate screening disagreement to human review (stub)` once per evidence. Evidence that agrees again resolves the review. Withdrawn evidence changes nothing. The manual decision is never changed. |

Reactors may only change preserved fields (`screening.manual`, `releases.*.manual`, `meta`). Opening and updating GitHub issues will be implemented as a reactor and will set `meta.issue_number`. It must follow the same issue rules as the bot (exact CVE ID title, `cve` label, one canonical issue).

## The triage bot

`internal/triagebot` reads a CVE issue's comments, parses commands, checks security-team membership, and commits the changed record through the GitHub contents API to `push.branch`. The write is conditional on the file's current blob SHA, so a concurrent change fails instead of being overwritten. The bot only changes `screening.manual`, `releases.*.manual`, and `meta.issue_number`.

Handled comments are tracked through a hidden marker in the bot's reply. Every invocation rescans the whole thread and the current assessment, so retries and manual reruns start from the real state instead of replaying anything. The user-facing behavior is documented in [Making triage decisions](../user-guide/triage.md), and the operational side in [Operations](operations.md#the-triage-bot).

## The website

`internal/presentation` renders a self-contained static site from the final assessments and the flavor inventory of the same run. It walks the records once, aggregates incrementally, and never touches the database or the network.

When you change it, keep these properties:

- Output is deterministic. CVE tables sort newest first, and releases sort numerically.
- Only maintained releases get pages and links. Historical ones appear on CVE pages without links.
- Flavor results filter package maps by flavor membership without changing the record.
- Every path segment built from data goes through the URL and path validators. A package identity that can't be parsed aborts the render.
- Links are relative to the page, so the site works under any URL prefix.
- Counts go through the shared number formatter.
- Cancellation is checked in the walk and page loops.

Templates live in `internal/presentation/templates/`, with `base.html` as the layout.

## Code map

| Area | Packages |
| --- | --- |
| CLI and pipeline wiring | `cmd/glvd2` |
| Triage bot | `cmd/triagebot`, `internal/triagebot` |
| Configuration | `internal/config`, `internal/configpath` |
| CVE input | `internal/cvelistv5`, `internal/model/cve_v5`, `internal/identifier`, `internal/cpe`, `internal/purl` |
| Debian input | `internal/debsectracker`, `internal/debian`, `internal/debmap`, `internal/db`, `internal/repository` (generated) |
| Garden Linux data | `internal/gardenlinux/...` (`glrd`, `sbomanalysis`, `inventory`, `shippedversions`, `flavorinventory`, `vendormap`, `pkgbuild`) |
| Mapping and filters | `internal/glmap`, `internal/debmap/filter` |
| Screening and suggestions | `internal/screening`, `internal/pkgsuggest` |
| Affectedness | `internal/affectedness`, `internal/releasestatus`, `internal/vers` |
| Records, merge, baseline | `internal/assessment` |
| Reactors | `internal/reactor` |
| Audit files | `internal/audit` |
| Git and publishing | `internal/git`, `internal/publish` |
| Website | `internal/presentation`, `internal/siteresult` |
| Shared helpers | `internal/whttp`, `internal/github`, `internal/logging`, `internal/sliceutil`, `internal/versioneddir`, `internal/buildinfo` |
