# TCP expressed as protocol number 6

resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "6"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
