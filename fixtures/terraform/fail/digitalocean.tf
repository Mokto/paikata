resource "digitalocean_spaces_bucket" "example" {
  acl = "public-read"
  force_destroy = true
  versioning { enabled = false }
}
resource "digitalocean_droplet" "example" {
  ssh_keys = []
}
resource "digitalocean_kubernetes_cluster" "example" {
  auto_upgrade = false
  surge_upgrade = false
}
resource "digitalocean_loadbalancer" "example" {
  redirect_http_to_https = false
  forwarding_rule { entry_protocol = "http" }
}
resource "digitalocean_firewall" "example" {
  inbound_rule { source_addresses = ["0.0.0.0/0"] }
  outbound_rule { destination_addresses = ["::/0"] }
}
