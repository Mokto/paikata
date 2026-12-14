resource "aws_security_group" "app" {
  description = "Application"
}
resource "aws_security_group_rule" "ssh" {
  security_group_id = aws_security_group.app.id
  type = "ingress"
  protocol = "tcp"
  from_port = 22
  to_port = 22
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_vpc_security_group_egress_rule" "out" {
  security_group_id = aws_security_group.app.id
  ip_protocol = "-1"
  cidr_ipv4 = "0.0.0.0/0"
}
resource "aws_vpc_security_group_ingress_rule" "internal" {
  security_group_id = aws_security_group.app.id
  description = "Private"
  ip_protocol = "tcp"
  from_port = 22
  to_port = 22
  cidr_ipv4 = "10.0.0.0/8"
}
resource "azurerm_network_security_group" "app" {
  name = "app"
}
resource "azurerm_network_security_rule" "remote" {
  network_security_group_name = azurerm_network_security_group.app.name
  direction = "Inbound"
  access = "Allow"
  protocol = "Tcp"
  destination_port_range = "3389"
  source_address_prefix = "Internet"
}
resource "azurerm_network_interface" "nic" {}
resource "azurerm_network_interface_security_group_association" "bound" {
  network_interface_id = azurerm_network_interface.nic.id
  network_security_group_id = azurerm_network_security_group.app.id
}
resource "azurerm_linux_virtual_machine" "server" {
  network_interface_ids = [azurerm_network_interface.nic.id]
}
