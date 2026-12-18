# Complementary ranges in separate security groups

resource "aws_security_group" "first" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/1"]
  }
}

resource "aws_security_group" "second" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    cidr_blocks = ["128.0.0.0/1"]
  }
}
