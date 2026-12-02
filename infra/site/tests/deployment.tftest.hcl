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

variables {
  deployment = {
    aws_account_id    = "123456789012"
    aws_region        = "eu-central-1"
    state_bucket_name = "example-state-bucket"
    site_bucket_name  = "example-site-bucket"
    github_repository = "example-owner/example-repository"
  }
}

run "deployment_disabled_by_default" {
  command = plan

  assert {
    condition     = github_actions_environment_variable.site["SITE_DEPLOY_ENABLED"].value == "false"
    error_message = "Deployment must default to disabled."
  }

  assert {
    condition = (
      toset(keys(github_actions_environment_variable.site)) == toset([
        "SITE_AWS_ACCOUNT_ID", "AWS_REGION", "SITE_AWS_ROLE_ARN", "SITE_BUCKET",
        "SITE_DISTRIBUTION_ID", "SITE_PUBLIC_URL", "SITE_DEPLOY_ENABLED",
      ])
    )
    error_message = "The site root must provide the variable names consumed by the deployment workflow."
  }

  assert {
    condition = (
      github_repository_environment.site.repository == "example-repository" &&
      github_repository_environment.site.environment == "site" &&
      github_repository_environment.site.deployment_branch_policy[0].custom_branch_policies &&
      !github_repository_environment.site.deployment_branch_policy[0].protected_branches &&
      github_repository_environment_deployment_policy.main.branch_pattern == "main"
    )
    error_message = "The site environment must restrict deployment to the main branch."
  }

  assert {
    condition = alltrue([
      for origin in aws_cloudfront_distribution.site.origin :
      length(origin.s3_origin_config) == 0
    ])
    error_message = "OAC origins must omit the empty legacy S3 origin block to avoid recurring provider diffs."
  }

  assert {
    condition = (
      aws_s3_bucket_public_access_block.site.block_public_acls &&
      aws_s3_bucket_public_access_block.site.block_public_policy &&
      aws_s3_bucket_public_access_block.site.ignore_public_acls &&
      aws_s3_bucket_public_access_block.site.restrict_public_buckets
    )
    error_message = "The site bucket must block all public access."
  }
}

run "deployment_permissions_are_scoped" {
  command = plan

  override_resource {
    target = aws_s3_bucket.site
    values = {
      arn = "arn:aws:s3:::example-site-bucket"
    }
  }

  override_resource {
    target = aws_cloudfront_distribution.site
    values = {
      arn = "arn:aws:cloudfront::123456789012:distribution/EXAMPLE"
    }
  }

  assert {
    condition = (
      length(data.aws_iam_policy_document.deployment.statement) == 3 &&
      alltrue([for statement in data.aws_iam_policy_document.deployment.statement : coalesce(statement.effect, "Allow") == "Allow"])
    )
    error_message = "Deployment permissions must contain only the three scoped grants."
  }

  assert {
    condition = alltrue([
      for statement in data.aws_iam_policy_document.deployment.statement :
      statement.actions == toset(["s3:ListBucket"]) &&
      statement.resources == toset(["arn:aws:s3:::example-site-bucket"]) &&
      toset(statement.condition) == toset([{
        test     = "StringLike"
        variable = "s3:prefix"
        values   = tolist(["site", "site/*"])
      }])
      if contains(statement.actions, "s3:ListBucket")
      ]) && length([
      for statement in data.aws_iam_policy_document.deployment.statement : statement
      if contains(statement.actions, "s3:ListBucket")
    ]) == 1
    error_message = "Bucket listing must be restricted to the site prefix in the content bucket."
  }

  assert {
    condition = (
      one([
        for statement in data.aws_iam_policy_document.deployment.statement : statement
        if contains(statement.actions, "s3:PutObject")
        ]).actions == toset([
        "s3:GetObject", "s3:PutObject", "s3:DeleteObject",
        "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts",
      ]) &&
      one([
        for statement in data.aws_iam_policy_document.deployment.statement : statement
        if contains(statement.actions, "s3:PutObject")
      ]).resources == toset(["arn:aws:s3:::example-site-bucket/site/*"])
    )
    error_message = "Object access must grant only sync permissions under the content bucket's site prefix."
  }

  assert {
    condition = (
      one([
        for statement in data.aws_iam_policy_document.deployment.statement : statement
        if contains(statement.actions, "cloudfront:CreateInvalidation")
      ]).actions == toset(["cloudfront:CreateInvalidation", "cloudfront:GetInvalidation"]) &&
      one([
        for statement in data.aws_iam_policy_document.deployment.statement : statement
        if contains(statement.actions, "cloudfront:CreateInvalidation")
      ]).resources == toset(["arn:aws:cloudfront::123456789012:distribution/EXAMPLE"])
    )
    error_message = "CloudFront access must be limited to invalidations for the site distribution."
  }
}
