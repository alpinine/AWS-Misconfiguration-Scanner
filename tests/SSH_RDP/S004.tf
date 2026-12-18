# RDP limited to a private subnet

resource "aws_security_group" "web" {
  ingress {
    from_port = 3389
    to_port   = 3389
    protocol  = "tcp"
    cidr_blocks = ["10.20.1.0/24"]
  }
}
