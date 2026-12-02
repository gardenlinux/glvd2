mock_provider "aws" {
  mock_data "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }
  }

  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}
mock_provider "github" {}

run "enable_deployment_with_existing_oidc_provider" {
  command = plan

  variables {
    deployment = {
      aws_account_id     = "123456789012"
      aws_region         = "eu-central-1"
      state_bucket_name  = "example-state-bucket"
      site_bucket_name   = "example-site-bucket"
      github_repository  = "example-owner/example-repository"
      deployment_enabled = true
    }
  }

  assert {
    condition     = github_actions_environment_variable.site["SITE_DEPLOY_ENABLED"].value == "true"
    error_message = "Enabling deployment must set the workflow upload flag to true."
  }

  assert {
    condition = (
      coalesce(one(data.aws_iam_policy_document.assume_deployment.statement).effect, "Allow") == "Allow" &&
      one(data.aws_iam_policy_document.assume_deployment.statement).actions == toset(["sts:AssumeRoleWithWebIdentity"]) &&
      one(one(data.aws_iam_policy_document.assume_deployment.statement).principals).type == "Federated" &&
      one(one(data.aws_iam_policy_document.assume_deployment.statement).principals).identifiers ==
      toset([data.aws_iam_openid_connect_provider.github.arn])
    )
    error_message = "Only web identity federation through the existing GitHub provider may assume the deployment role."
  }

  assert {
    condition = (
      toset(one(data.aws_iam_policy_document.assume_deployment.statement).condition) == toset([
        {
          test     = "StringEquals"
          variable = "token.actions.githubusercontent.com:aud"
          values   = tolist(["sts.amazonaws.com"])
        },
        {
          test     = "StringEquals"
          variable = "token.actions.githubusercontent.com:sub"
          values   = tolist(["repo:example-owner/example-repository:environment:site"])
        },
      ])
    )
    error_message = "OIDC trust must require the AWS audience and the exact repository's site environment."
  }
}
