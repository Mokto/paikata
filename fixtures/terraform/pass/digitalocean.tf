resource "digitalocean_spaces_bucket" "example" {
  acl = "private"
  force_destroy = false
  versioning { enabled = true }
}
resource "digitalocean_droplet" "example" {
  ssh_keys = ["demo"]
}
resource "digitalocean_kubernetes_cluster" "example" {
  auto_upgrade = true
  surge_upgrade = true
}
resource "digitalocean_loadbalancer" "example" {
  redirect_http_to_https = true
  forwarding_rule { entry_protocol = "http" }
}
resource "digitalocean_firewall" "example" {
  inbound_rule { source_addresses = ["10.0.0.0/8"] }
  outbound_rule { destination_addresses = ["fd00::/8"] }
}
