resource "nifcloud_instance" "example" {
  security_group = "internal"
  network_interface { network_id = "net-internal" }
}
resource "nifcloud_router" "example" {
  security_group = "internal"
  network_interface { network_id = "net-internal" }
}
resource "nifcloud_vpn_gateway" "example" {
  security_group = "internal"
}
resource "nifcloud_nas_instance" "example" {
  network_id = "net-internal"
}
resource "nifcloud_db_instance" "example" {
  network_id = "net-internal"
  backup_retention_period = 2
  publicly_accessible = false
}
resource "nifcloud_dns_record" "example" {
  type = "TXT"
  record = "sample"
}
resource "nifcloud_security_group" "example" {
  description = "internal"
}
resource "nifcloud_security_group_rule" "example" {
  type = "IN"
  description = "internal"
  cidr_ip = "10.0.0.0/8"
}
resource "nifcloud_nas_security_group" "example" {
  description = "internal"
  rule { cidr_ip = "10.0.0.0/8" }
}
resource "nifcloud_db_security_group" "example" {
  description = "internal"
  rule { cidr_ip = "10.0.0.0/8" }
}
