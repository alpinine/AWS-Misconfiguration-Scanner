# Inclusive port boundaries from 3300 through 3388

resource "aws_security_group" "web" {
  ingress {
    from_port = 3300
    to_port   = 3388
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
