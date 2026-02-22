terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "region" { type = string default = "us-east-1" }
variable "allowed_origins" { type = string }

provider "aws" { region = var.region }

resource "aws_iam_role" "lambda_role" {
  name = "edgecheck-diag-role"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}

resource "aws_lambda_function" "diag" {
  function_name = "edgecheck-diag"
  role          = aws_iam_role.lambda_role.arn
  handler       = "handler.handler"
  runtime       = "nodejs20.x"
  filename      = "../dist.zip"
  source_code_hash = filebase64sha256("../dist.zip")
  environment { variables = { ALLOWED_ORIGINS = var.allowed_origins } }
}

resource "aws_apigatewayv2_api" "http" { name = "edgecheck-diag" protocol_type = "HTTP" }
resource "aws_apigatewayv2_stage" "default" { api_id = aws_apigatewayv2_api.http.id name = "$default" auto_deploy = true }

resource "aws_apigatewayv2_integration" "lambda" {
  api_id                 = aws_apigatewayv2_api.http.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.diag.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "ping" { api_id = aws_apigatewayv2_api.http.id route_key = "GET /v1/ping" target = "integrations/${aws_apigatewayv2_integration.lambda.id}" }
resource "aws_apigatewayv2_route" "health" { api_id = aws_apigatewayv2_api.http.id route_key = "GET /healthz" target = "integrations/${aws_apigatewayv2_integration.lambda.id}" }
resource "aws_apigatewayv2_route" "options" { api_id = aws_apigatewayv2_api.http.id route_key = "OPTIONS /{proxy+}" target = "integrations/${aws_apigatewayv2_integration.lambda.id}" }

resource "aws_lambda_permission" "allow_apigw" {
  statement_id  = "AllowExecutionFromAPIGateway"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.diag.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.http.execution_arn}/*/*"
}

resource "aws_apigatewayv2_stage" "throttled" {
  api_id = aws_apigatewayv2_api.http.id
  name   = "prod"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = 20
    throttling_rate_limit  = 10
  }
}

output "api_url" { value = aws_apigatewayv2_stage.default.invoke_url }
