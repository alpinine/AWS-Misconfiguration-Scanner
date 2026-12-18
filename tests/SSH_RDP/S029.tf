# Access limited to another security group or the same group

resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port   = 22
    protocol  = "tcp"
    security_groups = ["sg-0123456789abcdef0"]
  }

  ingress {
    from_port = 3389
    to_port   = 3389
    protocol  = "tcp"
    self = true
  }
}
