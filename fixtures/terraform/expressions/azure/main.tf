terraform {
  cloud {
    workspaces {
      name = "offline"
    }
  }
}

provider "azurerm" {
  features {
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
  }
}

resource "azurerm_resource_group" "app" {
  name     = "app"
  location = "eastus"
}

resource "azurerm_virtual_network" "app" {
  name                = "network"
  location            = azurerm_resource_group.app.location
  resource_group_name = azurerm_resource_group.app.name
  address_space       = ["10.0.0.0/16"]
}

resource "azurerm_subnet" "internal" {
  name                 = "internal"
  virtual_network_name = azurerm_virtual_network.app.name
  resource_group_name  = azurerm_resource_group.app.name
  address_prefixes     = ["10.0.2.0/24"]
}

resource "azurerm_network_interface" "nic" {
  name                 = "nic"
  enable_ip_forwarding = true
  ip_configuration {
    name      = "private"
    subnet_id = azurerm_subnet.internal.id
  }
}
