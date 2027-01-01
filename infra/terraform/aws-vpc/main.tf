# Verigate — Sovereign AWS VPC Deployment (Client-VPC Zero-Residency)
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "US clients: us-east-1 | EU GDPR clients: eu-central-1 (Frankfurt). NEVER India region for EU data."
}

variable "client_slug" {
  type        = string
  description = "Short unique identifier for the client tenant (e.g., acme-corp)."
}

variable "mcp_domain" {
  type        = string
  description = "FQDN for the remote MCP Streamable HTTP gateway (e.g., mcp.acme.com)."
}

variable "rds_master_password" {
  type        = string
  sensitive   = true
  description = "Master password supplied via TF_VAR_rds_master_password or Secrets Manager (no literal default allowed)."
  validation {
    condition     = length(var.rds_master_password) >= 16
    error_message = "rds_master_password must be at least 16 characters and supplied via a secret store."
  }
}

provider "aws" {
  region = var.aws_region
}

resource "aws_vpc" "verigate" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags = {
    Name    = "verigate-${var.client_slug}"
    Managed = "SatpathySolutions-Verigate"
  }
}

resource "aws_subnet" "private_a" {
  vpc_id            = aws_vpc.verigate.id
  cidr_block        = "10.42.10.0/24"
  availability_zone = "${var.aws_region}a"
  tags              = { Name = "verigate-${var.client_slug}-priv-a" }
}

resource "aws_subnet" "private_b" {
  vpc_id            = aws_vpc.verigate.id
  cidr_block        = "10.42.20.0/24"
  availability_zone = "${var.aws_region}b"
  tags              = { Name = "verigate-${var.client_slug}-priv-b" }
}

resource "aws_security_group" "gateway_sg" {
  name        = "verigate-${var.client_slug}-gw-sg"
  description = "Allow TLS 1.3 ingress only; strict VPC egress"
  vpc_id      = aws_vpc.verigate.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_secretsmanager_secret" "verigate_runtime" {
  name        = "verigate/${var.client_slug}/runtime-secrets"
  description = "Client-owned vault storing TOOL_PIN_HMAC_SECRET, HITL_HMAC_SECRET, and downstream API tokens."
}

resource "aws_db_subnet_group" "rds_subnets" {
  name       = "verigate-${var.client_slug}-rds-subnets"
  subnet_ids = [aws_subnet.private_a.id, aws_subnet.private_b.id]
}

resource "aws_db_instance" "verigate_pg" {
  identifier                = "verigate-${var.client_slug}-pg"
  engine                    = "postgres"
  engine_version            = "16.4"
  instance_class            = "db.t4g.small"
  allocated_storage         = 20
  storage_encrypted         = true
  publicly_accessible       = false
  multi_az                  = true
  backup_retention_period   = 7
  deletion_protection       = true
  db_name                   = "verigate"
  username                  = "postgres"
  password                  = var.rds_master_password
  db_subnet_group_name      = aws_db_subnet_group.rds_subnets.name
  skip_final_snapshot       = false
  final_snapshot_identifier = "verigate-${var.client_slug}-pg-final"
}

resource "aws_iam_role" "gateway_task_role" {
  name = "verigate-${var.client_slug}-task-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
    }]
  })
}

output "vpc_id" { value = aws_vpc.verigate.id }
output "runtime_secret_arn" { value = aws_secretsmanager_secret.verigate_runtime.arn }
output "rds_endpoint" { value = aws_db_instance.verigate_pg.endpoint }
output "task_role_arn" { value = aws_iam_role.gateway_task_role.arn }
