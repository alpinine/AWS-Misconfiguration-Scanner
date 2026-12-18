# All protocols in one rule covering both management services

resource "aws_security_group" "web" {
  ingress {
    from_port = 0
    to_port   = 0
    protocol  = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
