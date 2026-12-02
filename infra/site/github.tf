provider "github" {
  owner = split("/", var.deployment.github_repository)[0]
}

locals {
  repository = split("/", var.deployment.github_repository)[1]
  variables = {
    SITE_AWS_ACCOUNT_ID  = var.deployment.aws_account_id
    SITE_AWS_ROLE_ARN    = aws_iam_role.deployment.arn
    AWS_REGION           = var.deployment.aws_region
    SITE_BUCKET          = aws_s3_bucket.site.id
    SITE_DISTRIBUTION_ID = aws_cloudfront_distribution.site.id
    SITE_PUBLIC_URL      = "https://${aws_cloudfront_distribution.site.domain_name}"
    SITE_DEPLOY_ENABLED  = tostring(var.deployment.deployment_enabled)
  }
}

resource "github_repository_environment" "site" {
  repository  = local.repository
  environment = "site"

  deployment_branch_policy {
    protected_branches     = false
    custom_branch_policies = true
  }
}

resource "github_repository_environment_deployment_policy" "main" {
  repository     = local.repository
  environment    = github_repository_environment.site.environment
  branch_pattern = "main"
}

resource "github_actions_environment_variable" "site" {
  for_each      = local.variables
  repository    = local.repository
  environment   = github_repository_environment.site.environment
  variable_name = each.key
  value         = each.value
}
