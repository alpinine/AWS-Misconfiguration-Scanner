# Instance count supplied at runtime

variable "replicas" {
  type = number
}

resource "aws_db_instance" "app" {
  count = var.replicas
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = true
}
