# Making triage decisions

[User Guide](README.md)

You record decisions by posting commands in the CVE's GitHub issue. The triage bot checks each command, writes the decision into the CVE's assessment, and replies with the outcome. The next pipeline run uses your decision, and the website shows it after that run is published.

## When to step in

- **Relevance is undecided.** The CVE is waiting for Debian, and it has been waiting longer than the escalation window (24 hours by default). The undecided list on the website is sorted by how long each CVE has waited.
- **A package needs review.** Its result is `affected-escalated` or `unknown-escalated`. See [When a human needs to look](assessments.md#when-a-human-needs-to-look).
- **An automated result is wrong.** For example, a CVE was screened as not relevant even though Garden Linux ships the software, or a package is shown as affected although the shipped build contains the fix.

## Setting up the issue

There is one issue per CVE.

- The title must be exactly the CVE ID, for example `CVE-2026-1234`. Nothing else.
- The issue needs the `cve` label.
- Open and closed issues both work. You don't need to reopen an issue to post a command.

The first accepted command binds the issue to the CVE's assessment. From then on, the bot only accepts commands for that CVE in that issue. Commands posted in a second issue for the same CVE are rejected with a link to the right one. If you find two unbound issues for the same CVE, remove the `cve` label from one of them before posting commands. Closing it isn't enough, because closed issues count too.

The CVE must already have an assessment, which means a pipeline run must have processed it. Commands for a CVE without an assessment are rejected. Post them again after the next run.

## Who can post commands

Only active members of the configured security team can make decisions. The bot rejects commands from anyone else and says so in its reply. Discussion in the issue is welcome. The bot ignores comments that don't contain a command.

## Writing a command

```text
/<command> [arguments] -- <reason>
```

- Start the comment with the command. Comments that don't start with `/` never wake the bot.
- Put one command per comment, all on one line. GitHub's visual line wrapping is fine, but a real line break makes the comment invalid if any of its lines starts with a command.
- Don't put discussion above or below the command. Post it as a separate comment.
- Arguments use `name=value` and come before `--`.
- The reason after `--` is required. It's free text, so spaces, quotes, and `=` need no escaping. Write it so another maintainer understands the decision without reading the whole thread.

## Commands

### Relevance

```text
/relevant pkg=libfoo -- The advisory concerns libfoo, which we ship in all releases
/relevant pkg=openssl,openssl3 -- Both source packages bundle the vulnerable code
/not-relevant -- Affects only the Windows client, which we don't ship
```

These set the manual relevance decision for the CVE, which overrides the automated one.

`/relevant` requires `pkg=` with one or more source package names, separated by commas without spaces. Use the source package name, for example `openssl`, not a binary package name or a PURL. The order doesn't matter, and duplicates are ignored. `/not-relevant` takes no packages.

The assigned packages replace the packages that screening matched. From the next assessment run on, affectedness is assessed for the assigned packages in every release that ships them. A release that doesn't ship an assigned package gets no result for it. After that run, you can correct the results with `/affectedness`. To change the assigned packages, post a new `/relevant` command with the complete list.

The bot checks the spelling of package names, but not whether Garden Linux ships them. A mistyped name is accepted and simply gets no results, so check the CVE page after the next run. Manual affectedness decisions for a package you drop from the list stay in place, but they're inactive. They're listed on the CVE page and don't count for any result. Remove them with `/clear` if they're no longer useful.

Your decision stays in effect when Debian decides later. If Debian then disagrees with it, for example by assigning different packages, assigning packages to a CVE you marked not relevant, or marking the CVE `NOT-FOR-US`, GLVD2 flags the disagreement for review but doesn't change your decision. A decision that contradicts a verdict Debian had already made is treated as deliberate and isn't flagged. To resolve a review and keep your decision, post it again with an updated justification.

Don't mark a CVE not relevant just because it's already fixed or because its impact seems low. Those are affectedness questions.

### Affectedness of one package in one release

```text
/affectedness release=1877.30 pkg=openssl status=fixed -- CVE-2026-1234.patch is applied in the 1877.30 build
```

| Argument | Value |
| --- | --- |
| `release` | The release version exactly as shown on the CVE page, for example `1877.30`. |
| `pkg` | The source package name, for example `openssl`. PURLs aren't accepted. |
| `status` | `affected`, `not-affected`, `fixed`, or `unknown`. |

The package must already have an automated result in that release. You can only correct existing results, not add packages. A decision applies to exactly one package in exactly one release. If several releases ship the same vulnerable version, post one command per release.

`status=unknown` records your decision but keeps the package in review. Use it when you want to document findings without settling the question.

### Withdrawing a decision

```text
/clear screening -- Debian has triaged it now, automated relevance is correct
/clear release=1877.30 pkg=openssl -- New build evidence, use the automated result again
```

`/clear screening` removes the manual relevance decision together with its assigned packages and justification. There is no way to withdraw only the packages, because the relevance decision and its packages are one decision. The automated relevance applies again, and the next run assesses the packages screening matched. Manual affectedness decisions are not touched. `/clear` with `release` and `pkg` removes the manual affectedness decision for that package and release. The automated result then applies again. Clearing a decision that doesn't exist does no harm. A bare `/clear` is rejected, and `screening` can't be combined with a release or package.

## What the bot does with your commands

Each new comment wakes the bot, which then processes all unanswered commands in the issue together.

- For each scope, the newest valid command from an authorized member wins. A scope is either the CVE's relevance or one package in one release. Older commands for the same scope are reported as superseded. Invalid commands don't supersede valid ones.
- Changes are committed to the assessment in one commit. The commit message records who asked for what, with the full command and reason.
- The bot replies with a **GLVD2 triage results** comment that links the commit and reports one outcome per command.

| Outcome | Meaning |
| --- | --- |
| Applied | The change was committed. |
| Already matching | The assessment already had this state. Nothing changed. |
| Superseded | A newer valid command for the same scope won. The reply links it. |
| Rejected | The command wasn't accepted. The reply gives the reason, such as a syntax error, an unknown package, or missing authorization. |

A few rules follow from how the bot keeps track of handled comments.

- Editing a command after the bot answered it has no effect. Post a new command instead.
- Don't edit or delete the bot's replies. They mark which comments are already handled.
- Adding a label or closing the issue doesn't record anything. Only commands do.

If the bot doesn't reply within a few minutes, ask the GLVD2 operators to check the **CVE Triage** workflow. They can re-run it for the issue.

## After a decision

1. Check the bot's reply. Make sure the outcome is **Applied** or **Already matching**, and that the release and package are the ones you meant.
2. Wait for the next pipeline run. It merges your decision with fresh automated data and recomputes the release and flavor results.
3. Check the CVE page on the website after that run is published. Look at the effective result and at whether anything still needs review.

Your decisions stay in place across runs, even when the automated data changes. They don't expire. If new evidence makes a decision wrong, post a new command for the same scope, or `/clear` it to go back to automation. The issue thread and the commit history show how a decision came about.

## What a good decision includes

- The question you are answering, relevance or the affectedness of a specific package and release.
- The conclusion and why the evidence supports it.
- Pointers to the evidence, such as advisories, tracker entries, upstream commits, or build patches.
- Any limits on the conclusion that the next reviewer should know about.

Post longer analysis as a normal comment in the issue, and keep the command's reason to a sentence or two that can stand on its own.
