# Inclusive port boundaries from 1 through 21

resource "aws_security_group" "web" {
  ingress {
    from_port = 1
    to_port   = 21
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
