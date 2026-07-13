# Dashboard: Cognito-authenticated read-only view for devs/app owners.
# One Lambda serves both the SPA (public shell) and the /api/* JSON
# endpoints; API Gateway (HTTP API) enforces a Cognito JWT authorizer on
# /api/* before the Lambda runs. Same-origin, so no CORS. CloudFront was
# skipped: free-plan account cannot create distributions without AWS
# support verification, and API Gateway already provides HTTPS.

# ---------- Cognito ----------

resource "aws_cognito_user_pool" "dashboard" {
  name = "${var.project_name}-dashboard"

  admin_create_user_config {
    # users are provisioned by the admin, no self-signup
    allow_admin_create_user_only = true
  }

  password_policy {
    minimum_length    = 12
    require_lowercase = true
    require_numbers   = true
    require_symbols   = false
    require_uppercase = true
  }

  auto_verified_attributes = ["email"]
}

resource "aws_cognito_user_pool_domain" "dashboard" {
  domain       = "${var.project_name}-${data.aws_caller_identity.current.account_id}"
  user_pool_id = aws_cognito_user_pool.dashboard.id
}

resource "aws_cognito_user_pool_client" "dashboard" {
  name         = "dashboard-spa"
  user_pool_id = aws_cognito_user_pool.dashboard.id

  # public SPA client: authorization code + PKCE, no secret
  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = ["openid", "email"]
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = [aws_apigatewayv2_stage.default.invoke_url]
  logout_urls                          = [aws_apigatewayv2_stage.default.invoke_url]

  access_token_validity  = 60
  id_token_validity      = 60
  refresh_token_validity = 12
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "hours"
  }
}

# ---------- Dashboard Lambda (SPA + read-only API) ----------

resource "aws_lambda_function" "api" {
  function_name    = "${var.project_name}-api"
  role             = aws_iam_role.api.arn
  runtime          = "python3.13"
  handler          = "detective.api.lambda_handler"
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  timeout          = 15
  memory_size      = 256

  environment {
    variables = {
      FINDINGS_TABLE    = aws_dynamodb_table.findings.name
      REPORTS_BUCKET    = aws_s3_bucket.reports.bucket
      CHAT_TABLE        = aws_dynamodb_table.chat.name
      CHAT_FUNCTION     = aws_lambda_function.chat.function_name
      CHAT_CONFIG_PARAM = aws_ssm_parameter.chat_config.name
      SCANNER_FUNCTION  = aws_lambda_function.scanner.function_name
      ARCH_FUNCTION     = aws_lambda_function.arch.function_name
      SCAN_REGIONS      = var.scan_regions
      ACCOUNTS_PARAM    = aws_ssm_parameter.accounts.name
      MEMBER_ROLE_NAME  = var.member_role_name
      TRUSTED_ROLE_ARNS = join(",", [
        aws_iam_role.scanner.arn, aws_iam_role.chat.arn,
        aws_iam_role.arch.arn, aws_iam_role.api.arn,
      ])
      COGNITO_CLIENT_ID = aws_cognito_user_pool_client.dashboard.id
      COGNITO_DOMAIN    = "https://${aws_cognito_user_pool_domain.dashboard.domain}.auth.${var.aws_region}.amazoncognito.com"
    }
  }
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/lambda/${aws_lambda_function.api.function_name}"
  retention_in_days = 14
}

resource "aws_iam_role" "api" {
  name = "${var.project_name}-api"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "api" {
  name = "dashboard-read"
  role = aws_iam_role.api.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadFindings"
        Effect   = "Allow"
        Action   = ["dynamodb:Scan"]
        Resource = aws_dynamodb_table.findings.arn
      },
      {
        Sid      = "ListRegions"
        Effect   = "Allow"
        Action   = ["ec2:DescribeRegions"]
        Resource = "*"
      },
      {
        Sid      = "ReadReports"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = "${aws_s3_bucket.reports.arn}/*"
      },
      {
        Sid      = "ListReports"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = aws_s3_bucket.reports.arn
      },
      {
        Sid      = "ChatConversations"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = aws_dynamodb_table.chat.arn
      },
      {
        Sid      = "InvokeChatAgent"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.chat.arn
      },
      {
        Sid      = "InvokeScanner"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.scanner.arn
      },
      {
        Sid      = "InvokeArch"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.arch.arn
      },
      {
        Sid      = "WriteArchJob"
        Effect   = "Allow"
        Action   = ["s3:PutObject"]
        Resource = "${aws_s3_bucket.reports.arn}/architecture/*"
      },
      {
        Sid      = "ProviderConfig"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter", "ssm:PutParameter"]
        Resource = [aws_ssm_parameter.chat_config.arn, aws_ssm_parameter.accounts.arn]
      },
      {
        # onboarding validation: prove the pasted member role's trust
        # policy actually lets us in before saving it to the registry
        Sid      = "AssumeOnboardedMemberRoles"
        Effect   = "Allow"
        Action   = ["sts:AssumeRole"]
        Resource = "arn:aws:iam::*:role/${var.member_role_name}"
      },
      {
        Sid    = "Logs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "${aws_cloudwatch_log_group.api.arn}:*"
      },
    ]
  })
}

# ---------- HTTP API: public static routes + JWT-protected /api ----------

resource "aws_apigatewayv2_api" "dashboard" {
  name          = "${var.project_name}-dashboard"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_authorizer" "cognito" {
  api_id           = aws_apigatewayv2_api.dashboard.id
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  name             = "cognito"

  jwt_configuration {
    audience = [aws_cognito_user_pool_client.dashboard.id]
    issuer   = "https://${aws_cognito_user_pool.dashboard.endpoint}"
  }
}

resource "aws_apigatewayv2_integration" "api" {
  api_id                 = aws_apigatewayv2_api.dashboard.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.invoke_arn
  payload_format_version = "2.0"
}

# JWT-protected data routes (most specific wins over the catch-all)
resource "aws_apigatewayv2_route" "api" {
  api_id             = aws_apigatewayv2_api.dashboard.id
  route_key          = "GET /api/{proxy+}"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.cognito.id
}

# JWT-protected write route for the chat panel (POST /api/chat)
resource "aws_apigatewayv2_route" "api_post" {
  api_id             = aws_apigatewayv2_api.dashboard.id
  route_key          = "POST /api/{proxy+}"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
  authorization_type = "JWT"
  authorizer_id      = aws_apigatewayv2_authorizer.cognito.id
}

# public static shell (index.html, app.js, config.js)
resource "aws_apigatewayv2_route" "static_root" {
  api_id    = aws_apigatewayv2_api.dashboard.id
  route_key = "GET /"
  target    = "integrations/${aws_apigatewayv2_integration.api.id}"
}

resource "aws_apigatewayv2_route" "static_files" {
  api_id    = aws_apigatewayv2_api.dashboard.id
  route_key = "GET /{proxy+}"
  target    = "integrations/${aws_apigatewayv2_integration.api.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.dashboard.id
  name        = "$default"
  auto_deploy = true
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowAPIGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.dashboard.execution_arn}/*/*"
}

# ---------- Outputs ----------

output "dashboard_url" {
  value = aws_apigatewayv2_stage.default.invoke_url
}

output "create_dashboard_user_command" {
  value = "aws cognito-idp admin-create-user --user-pool-id ${aws_cognito_user_pool.dashboard.id} --username <email> --user-attributes Name=email,Value=<email> Name=email_verified,Value=true --region ${var.aws_region}"
}
