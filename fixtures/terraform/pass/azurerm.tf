resource "azurerm_kubernetes_cluster" "example" {
  private_cluster_enabled = true
  azure_policy_enabled = true
  role_based_access_control_enabled = true
  disk_encryption_set_id = "key"
  addon_profile {
    oms_agent { enabled = true }
  }
  network_profile { network_policy = "azure" }
}
resource "azurerm_storage_account" "example" {
  https_traffic_only_enabled = true
  infrastructure_encryption_enabled = true
  name = "store"
  min_tls_version = "TLS1_2"
  account_replication_type = "GRS"
  network_rules {
    default_action = "Deny"
    bypass = ["AzureServices"]
  }
  blob_properties {
    delete_retention_policy { days = 7 }
  }
  queue_properties {
    logging { read = true }
  }
  customer_managed_key { key_vault_key_id = "key" }
}
resource "azurerm_storage_container" "example" {
  storage_account_name = azurerm_storage_account.example.name
  storage_account_id = azurerm_storage_account.example.id
  container_access_type = "private"
}
resource "azurerm_storage_queue" "example" {
  storage_account_name = azurerm_storage_account.example.name
  storage_account_id = azurerm_storage_account.example.id
}
resource "azurerm_data_factory" "example" {
  public_network_enabled = false
}
resource "azurerm_data_lake_store" "example" {
  encryption_state = "Enabled"
}
resource "azurerm_synapse_workspace" "example" {
  managed_virtual_network_enabled = true
}
resource "azurerm_managed_disk" "example" {
  encryption_settings { enabled = true }
}
resource "azurerm_key_vault" "example" {
  purge_protection_enabled = true
  soft_delete_retention_days = 7
  network_acls { default_action = "Deny" }
}
resource "azurerm_network_watcher_flow_log" "example" {
  enabled = true
  retention_policy {
    enabled = true
    days = 90
  }
}
resource "azurerm_network_interface" "example" {
  ip_forwarding_enabled = false
  ip_configuration {
    primary = true
  }
}
resource "azurerm_security_center_subscription_pricing" "example" {
  tier = "Standard"
}
resource "azurerm_postgresql_server" "example" {
  name = "pg"
  ssl_enforcement_enabled = true
  public_network_access_enabled = false
  ssl_minimal_tls_version_enforced = "TLS1_2"
}
resource "azurerm_postgresql_configuration" "connection_throttling" {
  server_name = azurerm_postgresql_server.example.name
  name = "connection_throttling"
  value = "on"
}
resource "azurerm_postgresql_configuration" "log_checkpoints" {
  server_name = azurerm_postgresql_server.example.name
  name = "log_checkpoints"
  value = "on"
}
resource "azurerm_postgresql_configuration" "log_connections" {
  server_name = azurerm_postgresql_server.example.name
  name = "log_connections"
  value = "on"
}
resource "azurerm_mysql_server" "example" {
  ssl_enforcement_enabled = true
  public_network_access_enabled = false
  ssl_minimal_tls_version_enforced = "TLS1_2"
}
resource "azurerm_mssql_server" "example" {
  name = "sql"
  minimum_tls_version = "1.2"
  public_network_access_enabled = false
}
resource "azurerm_mssql_server_security_alert_policy" "example" {
  server_name = azurerm_mssql_server.example.name
  email_addresses = ["alerts@example.invalid"]
  email_account_admins = true
  disabled_alerts = []
}
resource "azurerm_mssql_server_extended_auditing_policy" "example" {
  server_id = azurerm_mssql_server.example.id
  retention_in_days = 90
}
resource "azurerm_role_definition" "example" {
  assignable_scopes = ["/"]
  permissions { actions = ["Microsoft.Compute/virtualMachines/read"] }
}
resource "azurerm_security_center_contact" "example" {
  alert_notifications = true
  alerts_to_admins = true
  email = "alerts@example.invalid"
  phone = "123"
}
resource "azurerm_key_vault_secret" "example" {
  key_vault_id = azurerm_key_vault.example.id
  expiration_date = "2030-01-01T00:00:00Z"
  content_type = "text/plain"
}
resource "azurerm_key_vault_key" "example" {
  key_vault_id = azurerm_key_vault.example.id
  expiration_date = "2030-01-01T00:00:00Z"
}
resource "azurerm_network_security_group" "example" {
  security_rule {
    direction = "Inbound"
    access = "Allow"
    protocol = "Tcp"
    destination_port_range = "*"
    source_address_prefix = "10.0.0.0/8"
  }
  security_rule {
    direction = "Outbound"
    access = "Allow"
    protocol = "*"
    destination_address_prefix = "10.0.0.0/8"
  }
}
resource "azurerm_linux_function_app" "example" {
  https_only = true
}
resource "azurerm_linux_web_app" "example" {
  client_certificate_enabled = true
  https_only = true
  auth_settings { enabled = true }
  identity { type = "SystemAssigned" }
  site_config {
    minimum_tls_version = "1.2"
    http2_enabled = true
    ftps_state = "Disabled"
    application_stack {
      python_version = "3.10"
      php_version = "8.1"
    }
  }
}
resource "azurerm_linux_virtual_machine" "example" {
  custom_data = "echo demo"
  disable_password_authentication = true
  network_interface_ids = []
}
resource "azurerm_mssql_firewall_rule" "example" {
  server_id = azurerm_mssql_server.example.id
  start_ip_address = "10.0.0.1"
  end_ip_address = "10.0.0.10"
}
