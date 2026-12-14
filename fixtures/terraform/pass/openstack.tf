resource "openstack_compute_instance_v2" "example" {
  admin_pass = ""
}
resource "openstack_networking_secgroup_v2" "example" {
  description = "internal"
}
resource "openstack_fw_rule_v1" "example" {
  enabled = true
  action = "allow"
  source_ip_address = "10.0.0.0/8"
  destination_ip_address = "10.0.0.0/8"
}
resource "openstack_networking_secgroup_rule_v2" "ingress" {
  security_group_id = openstack_networking_secgroup_v2.example.id
  direction = "ingress"
  remote_ip_prefix = "10.0.0.0/8"
}
resource "openstack_networking_secgroup_rule_v2" "egress" {
  security_group_id = openstack_networking_secgroup_v2.example.id
  direction = "egress"
  remote_ip_prefix = "10.0.0.0/8"
}
