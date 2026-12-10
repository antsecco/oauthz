# An organization with a project and two apps: a single-page app and a
# confidential back-office app whose client secret is an output.
#
# The provider is not on the Terraform Registry yet: build it and point
# Terraform at it with a development override (docs/TERRAFORM.md,
# "Installing"), then, without `terraform init`:
#
#   export OAUTHZ_URL=https://acme.auth.example.com
#   export OAUTHZ_TOKEN=oaz_pat_...
#   terraform apply

terraform {
  required_providers {
    oauthz = {
      source = "antsecco/oauthz"
    }
  }
}

provider "oauthz" {}

variable "slug" {
  description = "The organization's short name."
  type        = string
  default     = "acme"
}

resource "oauthz_org" "acme" {
  slug = var.slug
  name = "Acme"
}

resource "oauthz_project" "shop" {
  org_id = oauthz_org.acme.id
  slug   = "shop"
  name   = "Shop"
}

resource "oauthz_app" "storefront" {
  project_id    = oauthz_project.shop.id
  name          = "Storefront"
  app_type      = "spa"
  redirect_uris = ["https://shop.example/callback"]
}

resource "oauthz_app" "back_office" {
  project_id                = oauthz_project.shop.id
  name                      = "Back office"
  app_type                  = "web"
  description               = "Staff tools"
  redirect_uris             = ["https://office.example/callback"]
  post_logout_redirect_uris = ["https://office.example/"]
  allowed_orgs              = [oauthz_org.acme.id]
  require_par               = true
}

output "storefront_client_id" {
  value = oauthz_app.storefront.client_id
}

output "back_office_client_secret" {
  value     = oauthz_app.back_office.client_secret
  sensitive = true
}
