# Public and private databases together

resource "aws_db_instance" "internal" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = false
}

resource "aws_db_instance" "reports" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = true
}
