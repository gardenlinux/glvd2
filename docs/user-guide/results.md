# Inspecting results

[User Guide](README.md)

The website is a read-only snapshot of the last successful GLVD2 run. Use it to understand a finding before you decide anything, and to check the result after your decision has been processed. You make decisions through [issue commands](triage.md), not on the site.

## Finding your way around

| Section | What you find there |
| --- | --- |
| Home | Maintained releases with their result counts, plus overall totals. |
| CVEs | A lookup by CVE ID and the list of **undecided** CVEs, sortable by how long they've been waiting. |
| Releases | One page per maintained release with its relevant CVEs, and a page per flavor. |
| Packages | One page per source package with its relevant CVEs across releases. |
| Statistics | Counts of manual decisions, automated screening reasons, and upstream CVE states. |

The search box in the header jumps straight to a CVE page by its ID. It isn't a full-text search.

Tables can be searched, sorted, and paged. Release and flavor tables also have filter buttons for affectedness and review state. Search and filters only hide rows. When you are checking whether a CVE is missing from a list, clear both first, and keep in mind that only one page of rows is shown at a time.

## Investigating a CVE

A CVE page has these sections, from top to bottom:

1. **Header.** The upstream description, state, publication date, the date GLVD2 first tracked the CVE, and links to the same CVE in other databases. A CVE rejected upstream gets a notice, but Garden Linux decisions that were already recorded are kept.
2. **Affectedness.** The relevance explanation, then one row per maintained release with its result, whether it needs review, and the contributing source packages.
3. **Release and flavor details.** For each release (including historical ones), the flavor coverage table and the package evidence table. This is where the actual evidence is. See [Reading the evidence](assessments.md#reading-the-evidence).
4. **Screening.** The automated relevance and its reason, any manual relevance decision with its justification, the manually assigned packages if there are any, and the matched packages. Assigned packages are assessed instead of the matched ones.
5. **References.** Links from the upstream CVE record.

A good order for an investigation:

1. Check screening. Is the CVE relevant, why, and which packages are assessed?
2. Find the release you care about in the affectedness table.
3. Open its details and read the package evidence: reason, basis, explanation, shipped version, and range.
4. If flavors matter, check the flavor's coverage and result.
5. Compare automated and manual rows, and note which packages still need review.
6. Use the links in the header to check upstream sources.

## When the site seems out of date

- A decision you just made won't show up right away. The bot records it immediately, but the site only changes after the next pipeline run has finished and the new site is published. Runs are scheduled a few times a day.
- The footer shows when the site was generated and which GLVD2 version built it. Use that to tell whether you're looking at a run that came after your decision.
- A missing CVE page means the CVE wasn't part of that snapshot, for example because it was published very recently. It doesn't mean the CVE is not relevant.
- If a newer run is published and your decision still isn't reflected, check the bot's reply in the issue first. Then report the CVE, release, and package to the GLVD2 team.
- Your browser caches the site's pages for up to 15 minutes. After a new site is published, wait a few minutes or force-reload the page.
