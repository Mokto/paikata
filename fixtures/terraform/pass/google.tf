resource "google_storage_bucket" "example" {
  name = "logs"
  uniform_bucket_level_access = true
  versioning { enabled = true }
  logging { log_bucket = "archive" }
  encryption { default_kms_key_name = "key" }
}
resource "google_storage_bucket_iam_member" "example" {
  bucket = google_storage_bucket.example.name
  member = "group:test@example.invalid"
  role = "roles/storage.objectViewer"
}
resource "google_project_iam_member" "broad" {
  role = "roles/viewer"
  member = "group:team@example.invalid"
}
resource "google_project_iam_member" "owner" {
  role = "roles/viewer"
  member = "group:team@example.invalid"
}
resource "google_folder_iam_member" "broad" {
  role = "roles/viewer"
  member = "group:team@example.invalid"
}
resource "google_folder_iam_member" "owner" {
  role = "roles/viewer"
  member = "group:team@example.invalid"
}
resource "google_organization_iam_member" "broad" {
  role = "roles/viewer"
  member = "group:team@example.invalid"
}
resource "google_organization_iam_member" "owner" {
  role = "roles/viewer"
  member = "group:team@example.invalid"
}
resource "google_bigquery_dataset" "example" {
  access { special_group = "projectOwners" }
}
resource "google_compute_disk" "example" {
  disk_encryption_key {
    kms_key_self_link = "key"
  }
}
resource "google_compute_instance" "example" {
  can_ip_forward = false
  shielded_instance_config {
    enable_vtpm = true
    enable_secure_boot = true
    enable_integrity_monitoring = true
  }
  metadata = {
    enable-oslogin = "true"
    block-project-ssh-keys = "true"
    serial-port-enable = "false"
  }
  network_interface {
  }
  service_account { email = "demo@example.invalid" }
  boot_disk { kms_key_self_link = "key" }
}
resource "google_compute_ssl_policy" "example" {
  min_tls_version = "TLS_1_2"
}
resource "google_compute_network" "example" {
  name = "net"
}
resource "google_compute_subnetwork" "example" {
  network = google_compute_network.example.name
  private_ip_google_access = true
  log_config { aggregation_interval = "INTERVAL_5_SEC" }
}
resource "google_dns_managed_zone" "example" {
  dnssec_config {
    state = "on"
    default_key_specs { algorithm = "rsasha256" }
  }
}
resource "google_kms_key_ring" "example" {
  name = "ring"
}
resource "google_kms_crypto_key" "example" {
  key_ring = google_kms_key_ring.example.id
  rotation_period = "7776000s"
}
resource "google_sql_database_instance" "postgres" {
  database_version = "POSTGRES_14"
  settings {
    backup_configuration { enabled = true }
    ip_configuration {
      ipv4_enabled = false
      ssl_mode = "ENCRYPTED_ONLY"
    }
    database_flags {
      name = "log_temp_files"
      value = "0"
    }
    database_flags {
      name = "log_min_messages"
      value = "ERROR"
    }
    database_flags {
      name = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name = "log_connections"
      value = "on"
    }
    database_flags {
      name = "log_disconnections"
      value = "on"
    }
    database_flags {
      name = "log_checkpoints"
      value = "on"
    }
  }
}
resource "google_sql_database_instance" "mysql" {
  database_version = "MYSQL_14"
  settings {
    backup_configuration { enabled = true }
    ip_configuration {
      ipv4_enabled = false
      ssl_mode = "ENCRYPTED_ONLY"
    }
    database_flags {
      name = "local_infile"
      value = "off"
    }
  }
}
resource "google_sql_database_instance" "sqlserver" {
  database_version = "SQLSERVER_14"
  settings {
    backup_configuration { enabled = true }
    ip_configuration {
      ipv4_enabled = false
      ssl_mode = "ENCRYPTED_ONLY"
    }
    database_flags {
      name = "contained database authentication"
      value = "off"
    }
    database_flags {
      name = "cross db ownership chaining"
      value = "off"
    }
  }
}
resource "google_container_cluster" "example" {
  name = "cluster"
  enable_legacy_abac = false
  enable_shielded_nodes = true
  logging_service = "logging.googleapis.com/kubernetes"
  monitoring_service = "monitoring.googleapis.com/kubernetes"
  resource_labels = { team = "demo" }
  ip_allocation_policy {}
  network_policy { enabled = true }
  private_cluster_config { enable_private_nodes = true }
  master_auth {
    client_certificate_config { issue_client_certificate = false }
  }
  node_config {
    service_account = "node@example.invalid"
    image_type = "COS_CONTAINERD"
    workload_metadata_config { mode = "GKE_METADATA" }
  }
  master_authorized_networks_config {}
}
resource "google_container_node_pool" "example" {
  cluster = google_container_cluster.example.name
  management {
    auto_repair = true
    auto_upgrade = true
  }
  node_config {
    service_account = "node@example.invalid"
    image_type = "COS_CONTAINERD"
    workload_metadata_config { mode = "GKE_METADATA" }
  }
}
resource "google_compute_firewall" "ingress" {
  network = "external"
  direction = "INGRESS"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports = ["443"]
  }
}
resource "google_compute_firewall" "egress" {
  network = "external"
  direction = "EGRESS"
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports = ["443"]
  }
}
resource "google_compute_project_metadata" "example" {
  metadata = { enable-oslogin = "true" }
}
resource "google_project" "example" {
  project_id = "project"
  auto_create_network = false
}
resource "google_project_iam_audit_config" "example" {
  project = google_project.example.project_id
  service = "allServices"
  audit_log_config { log_type = "ADMIN_READ" }
  audit_log_config { log_type = "DATA_READ" }
  audit_log_config { log_type = "DATA_WRITE" }
}
resource "google_iam_workload_identity_pool_provider" "example" {
  attribute_condition = "true"
}
