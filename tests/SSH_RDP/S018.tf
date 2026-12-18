# Inclusive port boundaries from 23 through 80

resource "aws_security_group" "web" {
  ingress {
    from_port = 23
    to_port   = 80
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
