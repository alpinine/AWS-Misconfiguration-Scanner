# SSH sources supplied at runtime

variable "sources" {
  type = list(string)
}

resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = var.sources
  }
}
