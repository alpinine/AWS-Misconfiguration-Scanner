# One wildcard allow among unrelated statements

resource "aws_iam_policy" "access" {
  policy = jsonencode({
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::course-fixture/*"
      },
      {
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
      },
      {
        "Effect": "Deny",
        "Action": "s3:DeleteObject",
        "Resource": "*"
      }
    ]
  })
}
