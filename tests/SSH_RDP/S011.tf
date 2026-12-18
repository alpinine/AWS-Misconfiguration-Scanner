# SSH inside a port range

resource "aws_security_group" "web" {
  ingress {
    from_port = 20
    to_port   = 25
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
