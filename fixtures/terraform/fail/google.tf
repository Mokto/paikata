resource "google_storage_bucket" "example" {
  name = "logs"
  uniform_bucket_level_access = false
  versioning { enabled = false }
  logging { log_bucket = "" }
  encryption { default_kms_key_name = "" }
}
resource "google_storage_bucket_iam_member" "example" {
  bucket = google_storage_bucket.example.name
  member = "allUsers"
  role = "roles/storage.objectViewer"
}
resource "google_project_iam_member" "broad" {
  role = "roles/iam.serviceAccountUser"
  member = "user:demo@gmail.com"
}
resource "google_project_iam_member" "owner" {
  role = "roles/owner"
  member = "serviceAccount:123-compute@developer.gserviceaccount.com"
}
resource "google_folder_iam_member" "broad" {
  role = "roles/iam.serviceAccountUser"
  member = "user:demo@gmail.com"
}
resource "google_folder_iam_member" "owner" {
  role = "roles/owner"
  member = "serviceAccount:123-compute@developer.gserviceaccount.com"
}
resource "google_organization_iam_member" "broad" {
  role = "roles/iam.serviceAccountUser"
  member = "user:demo@gmail.com"
}
resource "google_organization_iam_member" "owner" {
  role = "roles/owner"
  member = "serviceAccount:123-compute@developer.gserviceaccount.com"
}
resource "google_bigquery_dataset" "example" {
  access { special_group = "allAuthenticatedUsers" }
}
resource "google_compute_disk" "example" {
  disk_encryption_key {
    raw_key = "dGVzdA=="
  }
}
resource "google_compute_instance" "example" {
  can_ip_forward = true
  shielded_instance_config {
    enable_vtpm = false
    enable_secure_boot = false
    enable_integrity_monitoring = false
  }
  metadata = {
    enable-oslogin = "false"
    block-project-ssh-keys = "false"
    serial-port-enable = "true"
  }
  network_interface {
    access_config {}
  }
  service_account { email = "123-compute@developer.gserviceaccount.com" }
  boot_disk { kms_key_self_link = "" }
}
resource "google_compute_ssl_policy" "example" {
  min_tls_version = "TLS_1_0"
}
resource "google_compute_network" "example" {
  name = "net"
}
resource "google_compute_subnetwork" "example" {
  network = google_compute_network.example.name
  private_ip_google_access = false
}
resource "google_dns_managed_zone" "example" {
  dnssec_config {
    state = "off"
    default_key_specs { algorithm = "rsasha1" }
  }
}
resource "google_kms_key_ring" "example" {
  name = "ring"
}
resource "google_kms_crypto_key" "example" {
  key_ring = google_kms_key_ring.example.id
  rotation_period = "7776001s"
}
resource "google_sql_database_instance" "postgres" {
  database_version = "POSTGRES_14"
  settings {
    backup_configuration { enabled = false }
    ip_configuration {
      ipv4_enabled = true
      ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    }
    database_flags {
      name = "log_temp_files"
      value = "-1"
    }
    database_flags {
      name = "log_min_messages"
      value = "PANIC"
    }
    database_flags {
      name = "log_min_duration_statement"
      value = "0"
    }
    database_flags {
      name = "log_lock_waits"
      value = "off"
    }
    database_flags {
      name = "log_connections"
      value = "off"
    }
    database_flags {
      name = "log_disconnections"
      value = "off"
    }
    database_flags {
      name = "log_checkpoints"
      value = "off"
    }
  }
}
resource "google_sql_database_instance" "mysql" {
  database_version = "MYSQL_14"
  settings {
    backup_configuration { enabled = false }
    ip_configuration {
      ipv4_enabled = true
      ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    }
    database_flags {
      name = "local_infile"
      value = "on"
    }
  }
}
resource "google_sql_database_instance" "sqlserver" {
  database_version = "SQLSERVER_14"
  settings {
    backup_configuration { enabled = false }
    ip_configuration {
      ipv4_enabled = true
      ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    }
    database_flags {
      name = "contained database authentication"
      value = "on"
    }
    database_flags {
      name = "cross db ownership chaining"
      value = "on"
    }
  }
}
resource "google_container_cluster" "example" {
  name = "cluster"
  enable_legacy_abac = true
  enable_shielded_nodes = false
  logging_service = "none"
  monitoring_service = "none"
  resource_labels = {  }
  network_policy { enabled = false }
  private_cluster_config { enable_private_nodes = false }
  master_auth {
    client_certificate_config { issue_client_certificate = true }
  }
  node_config {
    service_account = ""
    image_type = "UBUNTU"
    workload_metadata_config { mode = "GCE_METADATA" }
  }
}
resource "google_container_node_pool" "example" {
  cluster = google_container_cluster.example.name
  management {
    auto_repair = false
    auto_upgrade = false
  }
  node_config {
    service_account = "node@example.invalid"
    image_type = "UBUNTU"
    workload_metadata_config { mode = "GCE_METADATA" }
  }
}
resource "google_container_cluster" "exposed" {
  master_authorized_networks_config {
    cidr_blocks { cidr_block = "0.0.0.0/0" }
  }
}
resource "google_compute_firewall" "ingress" {
  network = "external"
  direction = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports = ["0-65535"]
  }
}
resource "google_compute_firewall" "egress" {
  network = "external"
  direction = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports = ["0-65535"]
  }
}
resource "google_compute_project_metadata" "example" {
  metadata = { enable-oslogin = "false" }
}
resource "google_project" "example" {
  project_id = "project"
  auto_create_network = true
}
resource "google_project_iam_audit_config" "example" {
  project = google_project.example.project_id
  service = "storage.googleapis.com"
  audit_log_config { log_type = "ADMIN_READ" }
}
resource "google_iam_workload_identity_pool_provider" "example" {
  attribute_condition = ""
}
