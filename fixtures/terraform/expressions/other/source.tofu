resource "google_storage_bucket" "source" {
  name = "src"
  logging {
    log_bucket = google_storage_bucket.logs.name
  }
}
