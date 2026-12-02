terraform {
  required_version = "= 1.13.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.74.0"
    }
  }
}

variable "deployment" {
  description = "State bucket settings loaded from the shared infra/operator.tfvars."
  type = object({
    aws_account_id    = string
    aws_region        = string
    state_bucket_name = string
  })

  validation {
    condition     = can(regex("^[0-9]{12}$", var.deployment.aws_account_id))
    error_message = "Supply a twelve-digit AWS account ID."
  }

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.deployment.state_bucket_name))
    error_message = "Use a 3 to 63 character state bucket name with lowercase letters, digits and hyphens."
  }
}

provider "aws" {
  region              = var.deployment.aws_region
  allowed_account_ids = [var.deployment.aws_account_id]
}

resource "aws_s3_bucket" "state" {
  bucket        = var.deployment.state_bucket_name
  force_destroy = false

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "state" {
  statement {
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = data.aws_iam_policy_document.state.json
}

output "bucket_name" {
  value = aws_s3_bucket.state.id
}
