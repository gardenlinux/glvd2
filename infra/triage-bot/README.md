# Triage bot setup

The triage bot runs through GitHub Actions using a GitHub App. Setup is manual and
requires no OpenTofu, AWS credentials, remote state, or separately hosted service.

## Prerequisites

- Organization-owner or delegated permissions to create and install a GitHub App.
- Repository permissions to manage Actions secrets and variables.
- An existing security team in the organization that owns the repository.
- `main` as the repository's default branch, containing the bot code,
  `.github/workflows/cve-triage.yml`, config, and existing assessments under
  `assessments_dir` from `config/default.yaml`.

Optional CLI commands below require an authenticated GitHub CLI session with permission
to perform the corresponding operation. Replace all example identifiers with your own.

## 1. Register the GitHub App

Open `https://github.com/organizations/<ORG>/settings/apps` and choose **New GitHub App**.

- Choose a unique name, such as `Garden Linux CVE Triage`.
- Use this repository's URL as the homepage.
- Leave user authorization and callback settings unused.
- Disable **Webhook > Active**. GitHub Actions receives issue-comment events, so no
  webhook endpoint or event subscriptions are needed.
- Choose **Only on this account** for installation availability.

Set these permissions and leave other optional permissions disabled.

| Scope | Permission | Access |
| --- | --- | --- |
| Repository | Contents | Read and write |
| Repository | Issues | Read and write |
| Repository | Metadata | Read-only, automatically required |
| Organization | Members | Read-only |

Create the App and record its **Client ID**, not its numeric App ID. Also note its slug
from `https://github.com/apps/<app-slug>`.

## 2. Install the App and allow assessment commits

From the App settings, select **Install App**, choose the repository owner's
organization, and select **Only select repositories** with this repository selected.
Approve the permissions. Do not select **All repositories** for this setup.

Ensure all applicable `main` branch protection rules and rulesets allow the App to
commit assessment updates directly. If a bypass is needed, scope it to this App rather
than weakening protection for everyone.

The workflow discovers the installation automatically. No installation ID setting is
needed. Do not grant the App administrative permissions to provision itself.

## 3. Configure repository secrets and variables

On the App's settings page, select **Private keys > Generate a private key**. GitHub
will download a PEM file. Treat it as a long-lived credential.

In the repository, open **Settings > Secrets and variables > Actions**. Under
**Secrets**, create this repository secret, not an environment secret.

| Secret | Value |
| --- | --- |
| `TRIAGE_BOT_PRIVATE_KEY` | Entire PEM file, including the `BEGIN` and `END` lines |

Look up the numeric bot-user ID using GitHub CLI.

```bash
gh api 'users/<app-slug>[bot]' --jq '.id'
```

This is distinct from the App ID, Client ID, and installation ID. The bot trusts acknowledgement
comments from this user only.

Record the security team's URL slug from
`https://github.com/orgs/<ORG>/teams/<TEAM_SLUG>`. Command authors must be active members
of this team. The organization is always the repository owner.

Under **Variables**, create these repository variables.

| Variable | Value |
| --- | --- |
| `TRIAGE_BOT_CLIENT_ID` | Client ID from the App settings |
| `SECURITY_TEAM_SLUG` | Security team's URL slug, not its display name or full URL |
| `TRIAGE_BOT_USER_ID` | Numeric bot-user ID from the API lookup |
| `TRIAGE_BOT_ENABLED` | Set to `true` after setup to enable automatic and manual workflow jobs. Unset or `false` disables them. |

Alternatively, configure the same settings with GitHub CLI.

```bash
repo='OWNER/REPO'
gh secret set TRIAGE_BOT_PRIVATE_KEY --repo "$repo" < /secure/path/app.private-key.pem
gh variable set TRIAGE_BOT_CLIENT_ID --repo "$repo" --body '12345'
gh variable set SECURITY_TEAM_SLUG --repo "$repo" --body 'security-team'
gh variable set TRIAGE_BOT_USER_ID --repo "$repo" --body '34567'
```

Never commit the private key or put its contents in command arguments, configuration,
logs, or infrastructure state. Remove unnecessary local copies after upload, or retain
it only in approved secure storage. The workflow passes it only to the token-creation
action, not to the triage bot process.

For rotation, generate a replacement, update `TRIAGE_BOT_PRIVATE_KEY`, verify a new
workflow run, and then revoke the old key in the App settings.

## 4. Enable the workflow

After setup is complete, enable the triage job with this repository variable.

```bash
gh variable set TRIAGE_BOT_ENABLED --repo 'OWNER/REPO' --body 'true'
```

Set it to `false` or delete it to disable future jobs, including manual dispatches.
The flag gates the entire job, before checkout or token creation. It does not stop
jobs already running or affect direct CLI invocations.
