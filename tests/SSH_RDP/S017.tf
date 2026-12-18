# Inclusive port boundaries from 1 through 22

resource "aws_security_group" "web" {
  ingress {
    from_port = 1
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
