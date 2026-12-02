variable "deployment" {
  description = "Shared deployment settings loaded from infra/operator.tfvars."
  type = object({
    aws_account_id     = string
    aws_region         = string
    state_bucket_name  = string
    site_bucket_name   = string
    github_repository  = string
    deployment_enabled = optional(bool, false)
    name               = optional(string, "glvd2-site")
    price_class        = optional(string, "PriceClass_100")
  })

  validation {
    condition     = can(regex("^[0-9]{12}$", var.deployment.aws_account_id))
    error_message = "Supply a twelve-digit AWS account ID."
  }

  validation {
    condition = alltrue([
      for name in [var.deployment.state_bucket_name, var.deployment.site_bucket_name] :
      can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", name))
    ])
    error_message = "Use 3 to 63 character bucket names with lowercase letters, digits and hyphens."
  }

  validation {
    condition     = var.deployment.state_bucket_name != var.deployment.site_bucket_name
    error_message = "Use separate buckets for infrastructure state and site content."
  }

  validation {
    condition     = can(regex("^[a-zA-Z0-9-]{1,40}$", var.deployment.name))
    error_message = "Use at most 40 letters, digits or hyphens for the resource name prefix."
  }

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.deployment.github_repository))
    error_message = "Supply an exact owner/repository, without wildcards."
  }

  validation {
    condition     = contains(["PriceClass_100", "PriceClass_200", "PriceClass_All"], var.deployment.price_class)
    error_message = "Supply a supported CloudFront price class."
  }
}
