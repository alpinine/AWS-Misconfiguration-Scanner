# RDP inside a UDP port range

resource "aws_security_group" "web" {
  ingress {
    from_port = 3300
    to_port   = 3400
    protocol  = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
