variable "environment" {
  type = string
  default = "Dev"
}
variable "encryption" {
  type = map(bool)
  default = { dev = false, prod = true }
}
locals {
  env = lower(var.environment)
  secure = lookup(var.encryption, local.env, true)
}
module "data" {
  source = "./storage"
  enabled = local.secure
}
resource "aws_efs_file_system" "inverse" {
  encrypted = !module.data.enabled
}
resource "aws_efs_file_system" "direct" {
  encrypted = local.env == "prod" ? true : local.secure
}
resource "google_storage_bucket" "archive" {
  name = "archive-${var.environment}"
}
resource "google_storage_bucket_iam_binding" "readers" {
  bucket = google_storage_bucket.archive.name
  role = "roles/storage.objectViewer"
  members = ["allUsers"]
}
