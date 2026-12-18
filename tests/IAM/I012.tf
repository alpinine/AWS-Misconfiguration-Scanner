# Policy provided externally

variable "document" {
  type = string
}

resource "aws_iam_policy" "external" {
  policy = var.document
}
