# Public accessibility supplied at runtime

variable "exposure" {
  type = bool
}

resource "aws_db_instance" "app" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = var.exposure
}
