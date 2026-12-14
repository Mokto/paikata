resource "kubernetes_network_policy" "example" {
  spec {
    ingress {
      from {
        ip_block { cidr = "10.0.0.0/8" }
      }
    }
    egress {
      to {
        ip_block { cidr = "fd00::/8" }
      }
    }
  }
}
