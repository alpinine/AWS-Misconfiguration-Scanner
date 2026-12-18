# Inclusive port boundaries from 3389 through 3395

resource "aws_security_group" "web" {
  ingress {
    from_port = 3389
    to_port   = 3395
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
