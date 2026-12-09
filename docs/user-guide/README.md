# User Guide

GLVD2 is the Garden Linux Vulnerability Database. It combines upstream CVE records, the Debian Security Tracker, and what Garden Linux actually ships to answer two questions for every CVE:

1. **Is the CVE relevant to Garden Linux?** Does it concern software we ship or need to track? (Screening)
2. **Which releases are affected?** For each maintained release, is the shipped source package affected, fixed, not affected, or unknown? (Affectedness)

This guide is for Garden Linux maintainers and the security team. You don't need to build or run GLVD2 to use it. You read results on the static website and record decisions as commands in GitHub issues. People who build or operate GLVD2 should read the [Development and Operations Guide](../development-and-operations/README.md).

## How the work flows

GLVD2 runs several times a day in GitHub Actions. Each run:

- screens every CVE for relevance,
- assesses the relevant ones against the source packages shipped in each maintained release,
- commits the results to the repository and publishes an updated website.

Most CVEs are decided automatically. Where automation can't decide, the result is marked with **needs review** or the CVE stays **undecided**. That's where our maintainers and security team come in.

Human work on a CVE happens in its GitHub issue. There is one issue per CVE, and it holds the discussion, the decisions, and the bot's replies.

1. **Open the issue.** When a CVE is undecided, flagged for review, or simply wrong, open its issue, or create it if none exists yet. A new issue needs the `cve` label and the CVE ID as its exact title, for example `CVE-2026-1234`. See [Setting up the issue](triage.md#setting-up-the-issue).
2. **Discuss.** Investigate on the website and share your analysis in the issue as normal comments.
3. **Decide.** Post a triage command with a short reason. The triage bot checks that you are a member of the security team, records the decision in the CVE's assessment, and replies in the issue with the outcome.
4. **Check the result.** The next pipeline run picks up the decision and recomputes everything that depends on it. The website shows the change once that run has published it.

To change your mind later, post a new command in the same issue, or withdraw the decision to go back to the automated result. The issue thread stays the record of how each decision came about.

Your decisions are stored separately from the automated results. Later runs never overwrite them, and the website shows both side by side.

## Pages in this guide

- [Understanding assessments](assessments.md) explains relevance, affectedness, the evidence behind them, and where automation stops.
- [Inspecting results](results.md) shows how to use the website during an investigation.
- [Making triage decisions](triage.md) covers the issue workflow and every bot command.

## What GLVD2 does not cover

GLVD2 stops once relevance and affectedness are established and recorded. Fixing packages, shipping updates, writing advisories, and incident response happen outside GLVD2.

Recording a package as `affected` or closing a CVE issue doesn't start or track a fix. Raise the fix separately with the package maintainers.
