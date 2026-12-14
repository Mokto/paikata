resource "azurerm_kubernetes_cluster" "example" {
  private_cluster_enabled = false
  azure_policy_enabled = false
  role_based_access_control_enabled = false
  disk_encryption_set_id = ""
  addon_profile {
    oms_agent { enabled = false }
  }
  network_profile { network_policy = "" }
}
resource "azurerm_storage_account" "example" {
  https_traffic_only_enabled = false
  infrastructure_encryption_enabled = false
  name = "store"
  min_tls_version = "TLS1_0"
  account_replication_type = "LRS"
  network_rules {
    default_action = "Allow"
    bypass = ["None"]
  }
  blob_properties {
    delete_retention_policy { days = 0 }
  }
  customer_managed_key { key_vault_key_id = "" }
}
resource "azurerm_storage_container" "example" {
  storage_account_name = azurerm_storage_account.example.name
  storage_account_id = azurerm_storage_account.example.id
  container_access_type = "blob"
}
resource "azurerm_storage_queue" "example" {
  storage_account_name = azurerm_storage_account.example.name
  storage_account_id = azurerm_storage_account.example.id
}
resource "azurerm_data_factory" "example" {
  public_network_enabled = true
}
resource "azurerm_data_lake_store" "example" {
  encryption_state = "Disabled"
}
resource "azurerm_synapse_workspace" "example" {
  managed_virtual_network_enabled = false
}
resource "azurerm_managed_disk" "example" {
  encryption_settings { enabled = false }
}
resource "azurerm_key_vault" "example" {
  purge_protection_enabled = false
  soft_delete_retention_days = 7
  network_acls { default_action = "Allow" }
}
resource "azurerm_network_watcher_flow_log" "example" {
  enabled = false
  retention_policy {
    enabled = true
    days = 89
  }
}
resource "azurerm_network_interface" "example" {
  ip_forwarding_enabled = true
  ip_configuration {
    primary = true
    public_ip_address_id = "addr"
  }
}
resource "azurerm_security_center_subscription_pricing" "example" {
  tier = "Free"
}
resource "azurerm_postgresql_server" "example" {
  name = "pg"
  ssl_enforcement_enabled = false
  public_network_access_enabled = true
  ssl_minimal_tls_version_enforced = "TLS1_0"
}
resource "azurerm_postgresql_configuration" "connection_throttling" {
  server_name = azurerm_postgresql_server.example.name
  name = "connection_throttling"
  value = "off"
}
resource "azurerm_postgresql_configuration" "log_checkpoints" {
  server_name = azurerm_postgresql_server.example.name
  name = "log_checkpoints"
  value = "off"
}
resource "azurerm_postgresql_configuration" "log_connections" {
  server_name = azurerm_postgresql_server.example.name
  name = "log_connections"
  value = "off"
}
resource "azurerm_mysql_server" "example" {
  ssl_enforcement_enabled = false
  public_network_access_enabled = true
  ssl_minimal_tls_version_enforced = "TLS1_0"
}
resource "azurerm_mssql_server" "example" {
  name = "sql"
  minimum_tls_version = "1.0"
  public_network_access_enabled = true
}
resource "azurerm_mssql_server_security_alert_policy" "example" {
  server_name = azurerm_mssql_server.example.name
  email_addresses = []
  email_account_admins = false
  disabled_alerts = ["Sql_Injection"]
}
resource "azurerm_mssql_server" "extra" {
  name = "second"
}
resource "azurerm_mssql_server_extended_auditing_policy" "example" {
  server_id = azurerm_mssql_server.example.id
  retention_in_days = 89
}
resource "azurerm_role_definition" "example" {
  assignable_scopes = ["/"]
  permissions { actions = ["*"] }
}
resource "azurerm_security_center_contact" "example" {
  alert_notifications = false
  alerts_to_admins = false
  email = ""
  phone = ""
}
resource "azurerm_key_vault_secret" "example" {
  key_vault_id = azurerm_key_vault.example.id
  content_type = ""
}
resource "azurerm_key_vault_key" "example" {
  key_vault_id = azurerm_key_vault.example.id
}
resource "azurerm_network_security_group" "example" {
  security_rule {
    direction = "Inbound"
    access = "Allow"
    protocol = "Tcp"
    destination_port_range = "*"
    source_address_prefix = "Internet"
  }
  security_rule {
    direction = "Outbound"
    access = "Allow"
    protocol = "*"
    destination_address_prefix = "*"
  }
}
resource "azurerm_linux_function_app" "example" {
  https_only = false
}
resource "azurerm_linux_web_app" "example" {
  client_certificate_enabled = false
  https_only = false
  auth_settings { enabled = false }
  identity { type = "" }
  site_config {
    minimum_tls_version = "1.0"
    http2_enabled = false
    ftps_state = "AllAllowed"
    application_stack {
      python_version = "3.8"
      php_version = "7.4"
    }
  }
}
resource "azurerm_linux_virtual_machine" "example" {
  custom_data = "password=\"SYNTHETIC-DEMO-9876!\""
  disable_password_authentication = false
  network_interface_ids = [azurerm_network_interface.example.id]
}
resource "azurerm_mssql_firewall_rule" "example" {
  server_id = azurerm_mssql_server.example.id
  start_ip_address = "0.0.0.0"
  end_ip_address = "255.255.255.255"
}
