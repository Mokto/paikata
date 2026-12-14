resource "kubernetes_network_policy" "example" {
  spec {
    ingress {
      from {
        ip_block { cidr = "0.0.0.0/0" }
      }
    }
    egress {
      to {
        ip_block { cidr = "::/0" }
      }
    }
  }
}
