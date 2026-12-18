# Wildcards in descriptive text only

resource "aws_iam_policy" "access" {
  description = "Action: * Resource: * Effect: Allow"
  policy = jsonencode({
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::course-fixture/*"
      }
    ]
  })
}
