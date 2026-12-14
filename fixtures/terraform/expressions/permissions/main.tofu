data "aws_iam_policy_document" "access" {
  statement {
    actions   = ["s3:*", "iam:PassRole", "sqs:*"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "shared" {
  policy = data.aws_iam_policy_document.access.json
}

resource "aws_iam_role" "reader" { name = "reader" }
resource "aws_iam_role" "writer" { name = "writer" }

resource "aws_iam_role_policy_attachment" "reader" {
  role       = aws_iam_role.reader.name
  policy_arn = aws_iam_policy.shared.arn
}

resource "aws_iam_role_policy_attachment" "writer" {
  role       = aws_iam_role.writer.name
  policy_arn = aws_iam_policy.shared.arn
}

resource "aws_sqs_queue" "inline" {
  kms_master_key_id = "key"
  policy            = data.aws_iam_policy_document.access.json
}

resource "aws_ecs_task_definition" "service" {
  container_definitions = jsonencode([{
    name = "web"
    environment = [
      { name = "TOKEN", value = "first" },
      { name = "TOKEN", value = "second" },
      { name = "SETTING", value = "password=\"SYNTHETIC-DEMO-9876!\"" }
    ]
  }])
}
