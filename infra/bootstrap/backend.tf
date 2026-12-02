terraform {
  backend "s3" {
    bucket              = var.deployment.state_bucket_name
    key                 = "glvd2/bootstrap.tfstate"
    region              = var.deployment.aws_region
    allowed_account_ids = [var.deployment.aws_account_id]
    encrypt             = true
    use_lockfile        = true
  }
}
