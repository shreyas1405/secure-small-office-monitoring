# Mirror of the office policy as AWS security groups. For `terraform validate` only: never applied.
# Security groups are stateful and deny by default, so only permitted flows are listed.
# They cannot deny, so an internet rule also matches internal addresses on the way out;
# the target zone's own group still blocks that traffic on the way in.

terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "zones" {
  type = map(string)
}

variable "internal_network" {
  type = string
}

variable "internal_flows" {
  type = map(object({ source = string, target = string, protocol = string, ports = list(number) }))
}

variable "internet_flows" {
  type = map(object({ source = string, protocol = string, ports = list(number) }))
}

variable "published_flows" {
  type = map(object({ target = string, protocol = string, ports = list(number) }))
}

provider "aws" {
  region = var.region
}

locals {
  # AWS takes one port range per rule, so expand each flow. ICMP is echo request (type 8).
  expand = {
    for set, flows in {
      internal  = var.internal_flows
      internet  = { for key, flow in var.internet_flows : key => merge(flow, { target = "" }) }
      published = { for key, flow in var.published_flows : key => merge(flow, { source = "" }) }
      } : set => merge([
        for key, flow in flows : {
          for port in(length(flow.ports) > 0 ? flow.ports : [flow.protocol == "icmp" ? 8 : null]) :
          "${key}-${coalesce(port, 0)}" => {
            source   = flow.source
            target   = flow.target
            protocol = flow.protocol == "all" ? "-1" : flow.protocol
            from     = port
            to       = flow.protocol == "icmp" ? -1 : port
          }
        }
    ]...)
  }
}

resource "aws_vpc" "office" {
  cidr_block = var.internal_network
}

resource "aws_subnet" "zone" {
  for_each   = var.zones
  vpc_id     = aws_vpc.office.id
  cidr_block = each.value
}

resource "aws_security_group" "zone" {
  for_each    = var.zones
  name        = lower(each.key)
  description = "Office zone ${each.key}"
  vpc_id      = aws_vpc.office.id
}

resource "aws_vpc_security_group_ingress_rule" "internal" {
  for_each                     = local.expand.internal
  security_group_id            = aws_security_group.zone[each.value.target].id
  referenced_security_group_id = aws_security_group.zone[each.value.source].id
  ip_protocol                  = each.value.protocol
  from_port                    = each.value.from
  to_port                      = each.value.to
}

resource "aws_vpc_security_group_egress_rule" "internal" {
  for_each                     = local.expand.internal
  security_group_id            = aws_security_group.zone[each.value.source].id
  referenced_security_group_id = aws_security_group.zone[each.value.target].id
  ip_protocol                  = each.value.protocol
  from_port                    = each.value.from
  to_port                      = each.value.to
}

resource "aws_vpc_security_group_ingress_rule" "published" {
  for_each          = local.expand.published
  security_group_id = aws_security_group.zone[each.value.target].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = each.value.protocol
  from_port         = each.value.from
  to_port           = each.value.to
}

resource "aws_vpc_security_group_egress_rule" "internet" {
  for_each          = local.expand.internet
  security_group_id = aws_security_group.zone[each.value.source].id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = each.value.protocol
  from_port         = each.value.from
  to_port           = each.value.to
}
