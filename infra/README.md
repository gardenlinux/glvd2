# Infrastructure for the static HTML site

OpenTofu manages private S3 hosting, public CloudFront access, and GitHub OIDC deployment.
Infrastructure changes are manual. The Actions role cannot manage infrastructure or state.

- `site/` manages hosting and the GitHub deployment environment.
- `bootstrap/` optionally creates the shared state bucket, separate from site content.

For manual GitHub App and Actions configuration, see the [triage bot setup guide](triage-bot/README.md).
The triage bot setup does not use OpenTofu or the shared state bucket.

## Setup

Use the OpenTofu version pinned in `mise.toml`, authorized AWS operator credentials, and
an administrative `GITHUB_TOKEN` for the site root. The AWS account must already have the
GitHub OIDC provider (`https://token.actions.githubusercontent.com`, audience
`sts.amazonaws.com`). Operators need permission to list and read it.

Run all commands from the repository root:

```bash
cp infra/operator.tfvars.example infra/operator.tfvars
```

Get the existing deployment values from the current operators or check them inside
the AWS account.

## Apply changes

With the state bucket available:

```bash
tofu -chdir=infra/site init -var-file=../operator.tfvars
tofu -chdir=infra/site plan -var-file=../operator.tfvars -out=site.tfplan
# Review the saved plan before applying.
tofu -chdir=infra/site apply site.tfplan
```

Use the same commands under `infra/bootstrap/` for state-bucket changes. The roots share
one bucket with separate state keys and locks. Pass `-var-file=../operator.tfvars`
to subsequent commands that load the backend, including `state list` and `output`.

## Create the state bucket once

Skip this if a suitable state bucket already exists. Bootstrap needs only AWS credentials.
Start from a bootstrap directory that has not been initialized against remote state:

```bash
mv infra/bootstrap/backend.tf infra/bootstrap/backend.tf.disabled
tofu -chdir=infra/bootstrap init -var-file=../operator.tfvars
tofu -chdir=infra/bootstrap plan -var-file=../operator.tfvars -out=bootstrap.tfplan
# Review the saved plan before applying.
tofu -chdir=infra/bootstrap apply bootstrap.tfplan

mv infra/bootstrap/backend.tf.disabled infra/bootstrap/backend.tf
tofu -chdir=infra/bootstrap init -migrate-state -var-file=../operator.tfvars
tofu -chdir=infra/bootstrap state list -var-file=../operator.tfvars
tofu -chdir=infra/bootstrap plan -var-file=../operator.tfvars
```

Check the migration source and destination before confirming. Verify remote state and the
resulting plan before deleting local backups.

## Deployment

The public URL is the CloudFront hostname. CloudFront serves the private bucket's
`site/` prefix. The GitHub `site` environment allows only `main`, authenticating
to AWS through OIDC without stored AWS credentials.

Sync updates `site/` in place and deletes obsolete files. It is not atomic. Recover from a
partial upload by rerunning the complete pipeline. The site bucket is not versioned, and
CloudFront invalidation cannot clear the 15-minute browser cache of users.

## Local validation

No credentials or remote state are needed:

```bash
tofu fmt -check -recursive infra
for root in bootstrap site; do
  tofu -chdir="infra/$root" init -backend=false -var-file=../operator.tfvars.example
  tofu -chdir="infra/$root" validate -var-file=../operator.tfvars.example
  tofu -chdir="infra/$root" test -var-file=../operator.tfvars.example
done
```

Tests use mocked providers and plan-only runs.
