# Public configuration with zero instances

resource "aws_db_instance" "app" {
  count = 0
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = true
}
