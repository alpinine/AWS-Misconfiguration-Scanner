# All actions on a specific bucket path

resource "aws_iam_policy" "access" {
  policy = jsonencode({
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": "*",
        "Resource": "arn:aws:s3:::course-fixture/*"
      }
    ]
  })
}
