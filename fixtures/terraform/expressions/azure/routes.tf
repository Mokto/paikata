resource "azurerm_route_table" "app" {
  name                = "internal"
  resource_group_name = azurerm_resource_group.app.name
  location            = azurerm_resource_group.app.location
}

resource "azurerm_route" "local" {
  name                = "local"
  resource_group_name = azurerm_resource_group.app.name
  route_table_name    = azurerm_route_table.app.name
  address_prefix      = "10.0.0.0/16"
  next_hop_type       = "VnetLocal"
}

resource "azurerm_subnet_route_table_association" "app" {
  subnet_id      = azurerm_subnet.internal.id
  route_table_id = azurerm_route_table.app.id
}

resource "azurerm_network_security_group" "app" {
  name                = "internal"
  resource_group_name = azurerm_resource_group.app.name
  location            = azurerm_resource_group.app.location
}

resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = azurerm_subnet.internal.id
  network_security_group_id = azurerm_network_security_group.app.id
}
