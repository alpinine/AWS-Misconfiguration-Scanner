# Definite and conditional public database instances

variable "replicas" {
  type = number
}

resource "aws_db_instance" "app" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = true
}

resource "aws_db_instance" "optional" {
  count = var.replicas
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = true
}
