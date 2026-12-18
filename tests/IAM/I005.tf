# Wildcard allow expressed as a JSON heredoc

resource "aws_iam_policy" "access" {
  policy = <<-POLICY
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
      }
    ]
  }
  POLICY
}
