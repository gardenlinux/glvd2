# Understanding assessments

[User Guide](README.md)

An **assessment** is GLVD2's record of everything known and decided about one CVE. It holds the necessary upstream CVE data, the relevance decision, and an affectedness result for each shipped source package in each release. Automated findings and human decisions are stored side by side. An assessment isn't a final verdict. It changes as new data arrives and as people add decisions.

## Relevance

Relevance is a single decision per CVE. It answers whether the CVE concerns software Garden Linux ships or deliberately tracks. It doesn't say whether a particular release is affected.

| Relevance | Meaning |
| --- | --- |
| Relevant | The CVE concerns software tracked for Garden Linux. Look at affectedness next. |
| Not relevant | The CVE was rejected upstream, concerns something Garden Linux doesn't ship, or a person decided so. |
| Undecided | GLVD2 couldn't decide yet. Usually it's still waiting for Debian to triage the CVE. |

### How screening decides

The automated screening checks these in order and stops at the first one that applies.

| Order | Check | Result | Reason shown |
| --- | --- | --- | --- |
| 1 | The CVE record is rejected upstream | Not relevant | `rejected-upstream` |
| 2 | A curated Garden Linux mapping matches the CVE's identifiers | Relevant | `affects-gardenlinux-package` |
| 3 | The CVE concerns a component embedded in a shipped package, found through SBOMs | Relevant | `affects-vendored-dependency` |
| 4 | Debian assigned the CVE to source packages, and at least one is shipped | Relevant | `affects-debian-package` |
| 4 | Debian assigned the CVE, but none of those packages are shipped | Not relevant | `debian-package-not-shipped` |
| 5 | Debian marks the CVE `NOT-FOR-US` | Not relevant | `debian-not-for-us` |
| 6 | None of the above | Undecided | `awaiting-debian` |

"Shipped" means the source package appears in at least one maintained release. The packages found by screening are the **matched packages**. Unless a manual decision assigns other packages, they are the only packages assessed for affectedness later.

A manual relevance decision always wins over the automated one, and later automated results never replace it. The automated reason is still shown, so you can compare them. A manual relevant decision must assign at least one source package. These are assessed instead of the matched packages. The matched packages it replaces are shown as **superseded**. They stay as evidence, but they're no longer assessed.

The CVE page shows three blocks under **Screening**: the automated result, the manual decision, and the **effective** result GLVD2 acts on. The effective result names the assessment targets. Debian's verdict is shown on its own, even when another rule decided screening.

Undecided CVEs aren't an error. Debian often needs a few days to triage a new CVE. Once an undecided CVE has waited longer than the escalation window (24 hours by default, counted from when GLVD2 first saw it), it's due for human triage.

### When a manual decision contradicts Debian or upstream

A **disagreement** means a manual relevance decision says something different from what the CVE record or Debian says about the CVE. GLVD2 looks for disagreements so that a manual decision doesn't silently go stale when Debian or upstream later reach a different conclusion.

GLVD2 checks three facts: whether the CVE is rejected upstream, whether Debian marks it `NOT-FOR-US`, and which source packages Debian assigns to it. All packages Debian assigns count, including those Garden Linux doesn't ship. There is a disagreement in three cases.

- You decided the CVE is relevant, but it is rejected upstream or Debian marks it `NOT-FOR-US`.
- You decided the CVE is relevant, but the packages you assigned differ from the packages Debian assigns.
- You decided the CVE is not relevant, but Debian assigns packages to it and it is neither rejected nor `NOT-FOR-US`.

A CVE that is still waiting for Debian is never a disagreement. A manual decision made while this evidence was already shown is a deliberate override. The CVE page notes that it differs, but GLVD2 doesn't escalate it. GLVD2 escalates a disagreement for human review only when the evidence changes after the manual decision, for example when Debian decides after you did or changes its verdict. The CVE page then shows **Human review needed**.

The manual decision stays in effect while the disagreement is reviewed. The same evidence is escalated only once. The review is resolved when you change the manual decision, including only its justification, or when the evidence agrees with the decision again. Debian withdrawing its verdict neither resolves nor escalates a review.

## Affectedness

Affectedness is assessed only for relevant CVEs. For each maintained release, GLVD2 looks at every assessed source package that the release ships and records a result for it. These are the matched packages, or, if there is a manual relevant decision, the packages it assigns. Results refer to **source packages** and source versions, not the binary packages installed from them.

| Affectedness | Meaning |
| --- | --- |
| Affected | The shipped version is vulnerable, or is presumed vulnerable because no fix is known. |
| Fixed | The build contains a patch for the CVE, or the shipped version is outside the vulnerable range. This includes versions at or above the fixed version and versions older than the vulnerable code, so a fixed package may never have been vulnerable. |
| Not affected | Debian or the upstream data explicitly declares the shipped package not vulnerable. |
| Unknown | The evidence isn't enough for a reliable decision. |

GLVD2 records **Fixed** whenever a version comparison clears the package, because a version range alone can't tell a fixed release from one that never had the vulnerable code. A comparison needs a usable range, either from a Debian fixed version or from upstream version data GLVD2 can interpret.

### Where the evidence comes from

For each shipped package, GLVD2 tries these sources in order.

1. **Garden Linux build evidence.** If the package's Garden Linux build applies a patch whose filename names the CVE, the package is fixed. This always wins.
2. **The build lineage (provenance).** GLVD2 reads the build recipe to see whether Garden Linux takes the package from Debian unchanged (`taken-from-testing`), patches a Debian package (`patched-from-debian`), or builds it from upstream sources (`built-from-upstream`). If the lineage can't be determined (`unknown`), the result is unknown.
3. **Debian's verdict.** For Debian-based lineages, Debian's verdict for its unstable (sid) line is used. A Debian fixed version is compared with the version Garden Linux ships. If Debian has no usable verdict, GLVD2 moves on to upstream data.
4. **Upstream version data.** For upstream builds, or when Debian couldn't decide, GLVD2 reads the version ranges in the CVE record itself and compares them with the shipped upstream version. This only works if the record contains version ranges, either as affected version entries or as CPE applicability statements, in a form GLVD2 can interpret. If the record has no version data, or describes it in a way GLVD2 can't interpret, the result is unknown and needs review. For example, the Linux kernel is configured to use this path, with awareness of kernel branches.

The **authority** shown with a result tells you which source decided it: `pkg-build`, `debian`, or `upstream`.

### When a human needs to look

Two results are flagged as **needs review**.

| Reason | Result | Typical cause |
| --- | --- | --- |
| `affected-escalated` | Affected | Debian or upstream says affected, but there is no fixed version to compare against. |
| `unknown-escalated` | Unknown | The lineage is unknown, no source gave a usable answer, the version can't be compared, or the match is an embedded component. |

The evidence basis and explanation on each row tell you which case applies. Common ones:

- **No usable authority.** Neither Debian nor the upstream record gave a usable answer.
- **Ambiguous upstream data.** The CVE record lists several products, or describes version ranges GLVD2 doesn't interpret (for example negated or combined conditions).
- **Several Debian packages.** When a CVE is assigned to more than one Debian source package, upstream version data can't be attributed to a single package.
- **Version can't be compared.** The shipped version can't be ordered against the range.
- **Embedded component.** For a vendored dependency, GLVD2 doesn't yet compare the component's own version. Every such match is unknown and needs review.

### The release result

The release result combines the effective results of all its packages. A manual decision replaces the automated result for the same package and release.

A manual decision only counts where the release has an automated result for that package. Those exist only for assessment targets that the release ships, so a manual decision can never claim that a release ships a package. Other manual decisions, for example for a superseded package, are kept and listed as **inactive** on the CVE page. They don't count toward any release, flavor, or package result.

- The release is **affected** if at least one package is affected.
- The release is **unknown** if no package is affected, but at least one is unknown.
- The release is **fixed** if every package is fixed or not affected, and at least one is fixed.
- The release is **not affected** if every package is not affected.

One affected package is enough to make the release affected, even if every other package is fixed.

**Needs review** is separate from this result. A release needs review if at least one of its packages still needs a human decision. So an affected release can still have another package waiting for review.

A manual `affected`, `fixed`, or `not-affected` decision settles the review for that package. A manual `unknown` keeps the package in review.

## Flavors

A flavor result only uses the contributing source packages that are part of that flavor, so it can differ from the release result.

| Coverage | Meaning |
| --- | --- |
| Assessed | At least one contributing package is in the flavor. Read the flavor's result. |
| Outside scope | None of the contributing packages are in the flavor. |
| Not assessed | The release has no result for this CVE. |
| Flavor analysis unavailable | GLVD2 has no usable flavor package list for this release, or the release is historical. |

Don't assume the release result holds for every flavor when flavor analysis is unavailable.

## Maintained and historical releases

GLVD2 assesses the releases that GLRD lists as maintained. Once a release reaches end of life, it is no longer assessed. Its last results stay on CVE pages, marked as historical, but they aren't updated anymore. A later change of the assigned packages doesn't rewrite them.

## Reading the evidence

Each package row on a CVE page shows these fields.

| Field | What it tells you |
| --- | --- |
| Decision source | Whether the row is automated or a manual decision. |
| Status | The package's affectedness. |
| Reason | The decision code, such as `version-vulnerable` or `unknown-escalated`. |
| Evidence basis | How the decision was reached, such as `concrete-fix-version` or `fix-evidence`. |
| Explanation | A short description of the specific evidence. |
| Shipped version | The source version shipped in this release. |
| Vulnerable range | The range used for the version comparison, if there was one. |
| Authority | The source that decided: `pkg-build`, `debian`, or `upstream`. |
| Provenance | The build lineage. If a configured rule changed it, the automatic value and the rule's reason are shown too. |
| Vendored component | Marks a match on an embedded dependency rather than the package itself. |
| Justification | The reason given with a manual decision. |

Two things are easy to get wrong:

- A Debian fix only matters if Garden Linux ships that version. Debian having fixed a CVE doesn't mean a Garden Linux release has the fix.
- For a vendored component, don't compare the component's vulnerable range with the parent package's version. They describe different software.

## Glossary

| Term | Meaning |
| --- | --- |
| CVE | A published vulnerability identifier, such as `CVE-2024-1234`. |
| Screening | The automated relevance check. |
| Matched package | A source package that screening linked to the CVE. |
| Assigned package | A source package named in a manual relevant decision. Assigned packages are assessed instead of the matched ones. |
| Superseded package | A matched package replaced by a manual decision. It is kept as evidence but not assessed. |
| Assessment target | A source package that GLVD2 assesses for affectedness in every release that ships it. |
| Source package | The package that binary packages are built from. GLVD2 works on source packages. |
| Identity PURL | A package identifier such as `pkg:deb/debian/openssl`. It is unique where a short name might not be. |
| Maintained release | A Garden Linux release that hasn't reached end of life. |
| Flavor | A Garden Linux image variant, such as a cloud platform build, with its own package set. |
| Provenance | Where a package's build comes from: Debian unchanged, Debian with patches, or upstream. |
| Vendored component | A library or other dependency embedded in a package instead of packaged separately. |
| Needs review | At least one package result needs a human decision. |
