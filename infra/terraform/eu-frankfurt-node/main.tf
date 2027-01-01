# Verigate — EU GDPR Sovereign Node (AWS eu-central-1 Frankfurt)
module "eu_sovereign_vpc" {
  source              = "../aws-vpc"
  aws_region          = "eu-central-1"
  client_slug         = var.client_slug
  mcp_domain          = var.mcp_domain
  rds_master_password = var.rds_master_password
}

variable "client_slug" { type = string }
variable "mcp_domain" { type = string }
variable "rds_master_password" {
  type        = string
  sensitive   = true
  description = "Forwarded from TF_VAR_rds_master_password or Secrets Manager."
}

output "eu_vpc_id" {
  value = module.eu_sovereign_vpc.vpc_id
}
