resource "nifcloud_instance" "example" {
  security_group = ""
  network_interface { network_id = "net-COMMON_PRIVATE" }
}
resource "nifcloud_router" "example" {
  security_group = ""
  network_interface { network_id = "net-COMMON_PRIVATE" }
}
resource "nifcloud_vpn_gateway" "example" {
  security_group = ""
}
resource "nifcloud_nas_instance" "example" {
  network_id = "net-COMMON_PRIVATE"
}
resource "nifcloud_db_instance" "example" {
  network_id = "net-COMMON_PRIVATE"
  backup_retention_period = 1
  publicly_accessible = true
}
resource "nifcloud_dns_record" "example" {
  type = "TXT"
  record = "nifty-dns-verify=sample"
}
resource "nifcloud_security_group" "example" {
  description = ""
}
resource "nifcloud_security_group_rule" "example" {
  type = "IN"
  description = ""
  cidr_ip = "0.0.0.0/0"
}
resource "nifcloud_nas_security_group" "example" {
  description = ""
  rule { cidr_ip = "0.0.0.0/0" }
}
resource "nifcloud_db_security_group" "example" {
  description = ""
  rule { cidr_ip = "0.0.0.0/0" }
}
