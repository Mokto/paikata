resource "google_storage_bucket" "logs" {
  name = "sink"
  versioning {
    enabled = true
  }
}
