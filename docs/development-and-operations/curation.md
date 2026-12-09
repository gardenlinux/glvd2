# Curation

[Development and Operations Guide](README.md)

A few TOML files in `config/` hold hand-maintained knowledge that the automation can't derive. They apply to every CVE they match, so a single rule can change many assessments at once. To change a single CVE, use a [triage command](../user-guide/triage.md) instead.

All files are loaded and validated at the start of a run. An invalid file stops the run. Run `make fmt` after editing them to keep the TOML formatted.

You edit and commit these files yourself. The pipeline never resets or commits them. A local run uses your uncommitted edits, so you can try a change first. Scheduled runs use only what's committed on the target branch (see [Operations](operations.md#the-run-workflow)). The pipeline regenerates and commits the effects itself, in the assessments and the audit files in `_data/audit/` (see [Data layout](data-layout.md#audit-files)). Don't edit those by hand.

## Curated Garden Linux mappings

`config/gl_specific_packages.toml` makes CVEs relevant to a specific Garden Linux source package. Use it for software Debian doesn't track, such as Garden Linux's own packages, or where Debian marks a CVE `NOT-FOR-US` although Garden Linux ships the software.

```toml
[[rules]]
target_purl = "pkg:deb/gardenlinux/myspeciallib"
vendor_products = [{ vendor = "acme", product = "myspeciallib" }]
cpes = [{ vendor = "acme", product = "libmyspecial" }]
package_ids = [{ collection_url = "https://example.com/pkgs", package_name = "myspeciallib" }]
input_purls = ["pkg:generic/myspeciallib"]
```

Each rule maps any mix of CVE identifiers to one target source package. The identifiers of all rules must be disjoint. A CVE whose identifiers match a rule is screened as `affects-gardenlinux-package` with the target as its matched package. This check runs before the Debian checks, so it wins over a Debian `NOT-FOR-US`.

The target is then assessed like any other matched package. It must actually ship in a release (`deb/debian` and `deb/gardenlinux` namespaces are treated as the same package) to get results there. So, it must be present in the SBOMs of a release.

After a run, the commit diff of `_data/audit/gl_specific_mapping.json` and of the affected assessments shows the effect of the change.

## Identifier filters

`config/vendor_product_filter.toml`, `config/cpe_filter.toml`, and `config/package_id_filter.toml` remove noisy identifiers before CVE identifiers are correlated with Debian's package assignments. CVE records often name the affected product instead of the vulnerable component (for example "Red Hat Enterprise Linux"), or contain description fragments such as "php before 7.0.12" as a product name.

```toml
[[rules]]
groups = ["mozilla"]             # vendor, or collection URL for package IDs; "*" matches any
contains_filters = ["firefox"]   # also: prefix_filters, suffix_filters, equals
equals = ["thunderbird"]
# discard_all = true             # drop everything in these groups
```

An identifier is discarded if any rule matches it. Vendor/product pairs and CPEs have separate files because their spelling differs.

The filters only affect the identifier mapping in `_data/audit/deb_mapping_result.json` and the package suggestions derived from it. These suggestions are a heuristic that never changes a screening decision or an assessment. Today they only appear in the escalation log for CVEs that have waited too long for a Debian verdict (see [Architecture](architecture.md)). Review the audit diff after a change.

## Package-build provenance overrides

`config/pkgbuild_provenance_overrides.toml` fixes the build provenance of a source package when the automatic recipe analysis gets it wrong or isn't what we want to assess against.

```toml
[linux]
provenance = "built-from-upstream"
reason = "Assess kernel versions using upstream applicability and branch-specific affectedness."
```

- The table name is the exact Debian source package name. The rule applies to every version of it. There are no wildcards or per-release rules.
- `provenance` is one of `taken-from-testing`, `patched-from-debian`, `built-from-upstream`, or `unknown`. `reason` is required.
- Unknown keys and invalid values stop the run. An empty file means no overrides.

The overridden provenance decides which authority the resolver uses. Build fix evidence still wins over it. For `linux`, the rule makes GLVD2 use upstream version data with kernel branch awareness instead of Debian's sid verdict. When the upstream data is missing or ambiguous, the result is unknown. There is no fallback to Debian.

**Every change to this file needs a bump of `algorithmVersion` in `internal/gardenlinux/pkgbuild/store.go` in the same commit, even if only a reason changes.** Package-build analyses are cached, and the override is applied when an analysis is created. Without the bump, cached analyses keep their old provenance. With it, the next run discards the whole cache and rebuilds only the analyses it needs.

When an override applies, each affected package status in the assessments has `provenance` set to the overridden value and gets a `provenance_override` field with the automatic classification and the configured provenance and reason. The website shows both in the provenance column. After a rule is removed and `algorithmVersion` is bumped, the next run drops the `provenance_override` field again.
