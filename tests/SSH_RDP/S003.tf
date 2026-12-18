# RDP over TCP from all IPv4 addresses

resource "aws_security_group" "web" {
  ingress {
    from_port = 3389
    to_port   = 3389
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
