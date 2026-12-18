# Identically named tag on an unrelated resource

resource "aws_s3_bucket" "archive" {
  tags = {
    publicly_accessible = "true"
  }
}

resource "aws_db_instance" "app" {
  engine         = "postgres"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "dbadmin"
  manage_master_user_password = true
  publicly_accessible = false
}
