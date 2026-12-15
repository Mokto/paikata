provider "google" {
  project = "offline"
  region  = "us-central1"
}

resource "google_service_account" "app" {
  account_id = "archive"
}

resource "google_storage_hmac_key" "app" {
  service_account_email = "archive@offline.iam.gserviceaccount.com"
}

locals {
  buckets = zipmap(["archive"], ["offline-archive"])
}

resource "google_storage_bucket" "archive" {
  name     = local.buckets[google_service_account.app.account_id]
  location = "US"
}

resource "google_storage_bucket_object" "index" {
  bucket  = google_storage_bucket.archive.name
  name    = "index"
  content = "fixture"
}
