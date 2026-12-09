# Data layout

[Development and Operations Guide](README.md)

All paths below are the defaults from `config/default.yaml`. Directories starting with an underscore are ignored by Go's package discovery, so the huge data trees don't slow down `go` commands or editors.

```
_data/
├── assessments/     committed   one JSON file per CVE, including human decisions
├── audit/           committed   mapping and inventory evidence, rewritten every run
├── pkg-build/       committed   cache of package-build analyses
├── sbom-analysis/   committed   cache of per-release SBOM analyses
├── tmp/             ignored     scratch files, including internal.sqlite
└── site/            ignored     rendered websites, one directory per run
_submodules/
├── cvelistV5/                   CVE records (CVEProject/cvelistV5)
└── debian-security-tracker/     Debian Security Tracker data (salsa.debian.org)
```

`_data/tmp/` and `_data/site/` are in `.gitignore`. `.ignore` excludes `_data/` and `_submodules/` from tools that respect it, such as ripgrep, and `config/syft.yaml` keeps them out of GLVD2's own SBOM.

The pipeline owns the four committed `_data/` directories and both submodules. It resets them to `HEAD` at the start of every run, so commit any change you want to keep (see [Publishing](operations.md#publishing)). Changing these paths by hand is an exceptional repair, not a normal workflow. Make triage decisions through the triage bot and mapping changes through the [curation files](curation.md).

## Assessments

`_data/assessments/<year>/<n>xxx/<CVE-ID>.json`, bucketed like CVEListV5. For example, `CVE-2024-3651` lives in `2024/3xxx/`. The format and the ownership rules are described in [Architecture](architecture.md#the-assessment-record).

This is the only directory that holds information nobody can regenerate: the human decisions. Everything else in it is recomputed on every run.

## Audit files

`_data/audit/` holds JSON files that make the run's intermediate results reviewable:

| File | Content |
| --- | --- |
| `deb_mapping_result.json` | CVE identifiers mapped to Debian packages, after filtering. |
| `deb_package_identifiers.json` | All identifiers seen for each Debian package. |
| `gl_specific_mapping.json` | The curated Garden Linux mappings. |
| `gl_package_inventory.json` | All shipped source packages across maintained releases. |
| `vendored_inclusion.json` | Embedded components and the packages that ship them. |
| `shipped_versions_index.json` | Shipped source package versions per release. |
| `flavor_inventory.json` | Flavor membership per release. |

The commit diff of this directory is often the quickest way to see what a curation or code change did.

## Package-build analyses

`_data/pkg-build/version.json` holds the analysis algorithm version. Analyses are in `_data/pkg-build/packages/<source-package>.json`, one entry per version, with the provenance, the detected CVE patches, and the raw recipe signals.

An analysis is created the first time a package version is assessed and reused after that. When `algorithmVersion` in `internal/gardenlinux/pkgbuild/store.go` differs from `version.json`, the whole directory is deleted and rebuilt as needed. Bump it whenever the analysis logic or the provenance overrides change. A malformed `version.json` stops the run without deleting anything.

## SBOM analyses

`_data/sbom-analysis/<release>/release.json` lists the analyzed SBOMs with checksums. `analyses/<flavor>.json` holds the extracted source packages for each flavor. Only the extracted data is kept, not the raw SBOMs.

A release is analyzed once, when its directory doesn't exist yet. After that the snapshot is reused without asking GitHub again. A release without published SBOMs gets an explicit empty snapshot and uses the package index fallback.

### No automatic invalidation

Unlike the package-build analyses, SBOM analyses have no algorithm version. A code change to the extraction doesn't invalidate existing snapshots, and changed SBOMs on GitHub aren't noticed. Every release keeps the snapshot from its first analysis until you remove it.

To pick up changed SBOMs, or to rerun the extraction after a code change, delete the release's whole directory **and commit the deletion**. After an extraction change, do this for every release directory. The next run rebuilds them. Deleting single files breaks the checksums and stops the run. An uncommitted deletion is undone at the start of the next run.

## Scratch files and sites

`_data/tmp/internal.sqlite` is recreated on every run. Don't store anything there.

`_data/site/<timestamp>-<random>/` holds one rendered site per run, including failed partial renders. They pile up locally. Delete old ones when you no longer need them. Each is hundreds of thousands of files, so don't search the whole `_data/site/` tree.

Every file uses an inode, and a filesystem has a fixed number of them. As runs pile up, a disk can run out of inodes while it still has plenty of free space. Writes then fail with "No space left on device". Check inode usage with `df -i .` from the repository root. If `IUse%` is high, delete old runs.

## Submodules

The submodules are registered under the logical names `submodules/cvelistV5` and `submodules/debian-security-tracker`, so their object stores live in `.git/modules/submodules/`. The Run workflow caches exactly that directory.

Don't change or update the submodules by hand. A normal run initializes them and updates them to the latest upstream commit. The updated pointers are committed with the run's output, so each run records the data it used.
