terraform {
  required_version = "= 1.13.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.74.0"
    }
    github = {
      source  = "integrations/github"
      version = "= 6.13.0"
    }
  }
}

provider "aws" {
  region              = var.deployment.aws_region
  allowed_account_ids = [var.deployment.aws_account_id]

  default_tags {
    tags = {
      Project   = "glvd2"
      ManagedBy = "OpenTofu"
    }
  }
}
