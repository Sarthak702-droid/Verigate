# Verigate — EU GDPR Sovereign Node (AWS eu-central-1 Frankfurt)
module "eu_sovereign_vpc" {
  source      = "../aws-vpc"
  aws_region  = "eu-central-1"
  client_slug = var.client_slug
  mcp_domain  = var.mcp_domain
}

variable "client_slug" { type = string }
variable "mcp_domain" { type = string }

output "eu_vpc_id" {
  value = module.eu_sovereign_vpc.vpc_id
}
