resource "google_storage_bucket" "local" {
  name     = "offline-local"
  location = "US"
  versioning {
    enabled = false
  }
}

resource "google_storage_bucket" "protected" {
  name     = "offline-protected"
  location = "US"
  versioning {
    enabled = true
  }
}
