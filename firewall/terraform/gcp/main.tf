# Mirror of the office policy as a Google Cloud VPC. For `terraform validate` only: never applied.
# Firewall rules are stateful, so replies need no rules. policy.auto.tfvars.json is generated.
# GCP cannot match on ICMP type, so the ping rules allow all ICMP.

terraform {
  required_version = ">= 1.7"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
  }
}

variable "project" {
  type    = string
  default = "validate-only"
}

variable "region" {
  type    = string
  default = "asia-south1"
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

provider "google" {
  project = var.project
  region  = var.region
}

resource "google_compute_network" "office" {
  name                    = "office"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "zone" {
  for_each      = var.zones
  name          = lower(each.key)
  network       = google_compute_network.office.id
  ip_cidr_range = each.value
}

# Instances carry their zone name as a network tag, for example "vlan20".

resource "google_compute_firewall" "internal_in" {
  for_each      = var.internal_flows
  name          = "in-${each.key}"
  network       = google_compute_network.office.id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = [var.zones[each.value.source]]
  target_tags   = [lower(each.value.target)]

  allow {
    protocol = each.value.protocol
    ports    = each.value.ports
  }
}

resource "google_compute_firewall" "published_in" {
  for_each      = var.published_flows
  name          = "in-${each.key}"
  network       = google_compute_network.office.id
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = [lower(each.value.target)]

  allow {
    protocol = each.value.protocol
    ports    = each.value.ports
  }
}

resource "google_compute_firewall" "deny_in" {
  name          = "in-deny-all"
  network       = google_compute_network.office.id
  direction     = "INGRESS"
  priority      = 65000
  source_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# Outbound order matters: allowed internal flows, then no other internal traffic, then the internet.

resource "google_compute_firewall" "internal_out" {
  for_each           = var.internal_flows
  name               = "out-${each.key}"
  network            = google_compute_network.office.id
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = [var.zones[each.value.target]]
  target_tags        = [lower(each.value.source)]

  allow {
    protocol = each.value.protocol
    ports    = each.value.ports
  }
}

resource "google_compute_firewall" "deny_internal_out" {
  name               = "out-deny-internal"
  network            = google_compute_network.office.id
  direction          = "EGRESS"
  priority           = 2000
  destination_ranges = [var.internal_network]

  deny {
    protocol = "all"
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "internet_out" {
  for_each           = var.internet_flows
  name               = "out-${each.key}"
  network            = google_compute_network.office.id
  direction          = "EGRESS"
  priority           = 3000
  destination_ranges = ["0.0.0.0/0"]
  target_tags        = [lower(each.value.source)]

  allow {
    protocol = each.value.protocol
    ports    = each.value.ports
  }
}

resource "google_compute_firewall" "deny_out" {
  name               = "out-deny-all"
  network            = google_compute_network.office.id
  direction          = "EGRESS"
  priority           = 65000
  destination_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }
}
