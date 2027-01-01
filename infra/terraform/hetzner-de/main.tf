# Verigate — Hetzner Germany Dedicated GDPR Single-Tenant Node
terraform {
  required_version = ">= 1.6"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.48"
    }
  }
}

variable "client_slug" { type = string }
variable "ssh_key_name" { type = string }

resource "hcloud_server" "verigate_node" {
  name        = "verigate-${var.client_slug}-de"
  image       = "ubuntu-24.04"
  server_type = "cpx31"
  location    = "fsn1" # Falkenstein, Germany (Strict EU GDPR residency)
  ssh_keys    = [var.ssh_key_name]

  labels = {
    product = "verigate"
    residency = "eu-de"
    client  = var.client_slug
  }
}

output "ipv4_address" {
  value = hcloud_server.verigate_node.ipv4_address
}
