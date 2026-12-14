terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.60"
    }
  }
}

provider "aws" {
  region = var.region
}

# Blocklist maintained automatically by the SOAR playbook (webshield/soar/actions.py)
resource "aws_wafv2_ip_set" "blocklist" {
  name               = "${var.name}-blocklist"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = []

  lifecycle {
    # SOAR adds addresses at runtime - don't let Terraform wipe them.
    ignore_changes = [addresses]
  }
}

resource "aws_wafv2_web_acl" "this" {
  name  = "${var.name}-web-acl"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  # 0. Automated blocklist from incident response
  rule {
    name     = "soar-blocklist"
    priority = 0
    action {
      block {}
    }
    statement {
      ip_set_reference_statement {
        arn = aws_wafv2_ip_set.blocklist.arn
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "soar-blocklist"
      sampled_requests_enabled   = true
    }
  }

  # 1-4. AWS managed baseline (OWASP Top 10 coverage)
  dynamic "rule" {
    for_each = {
      AWSManagedRulesCommonRuleSet          = 1
      AWSManagedRulesSQLiRuleSet            = 2
      AWSManagedRulesKnownBadInputsRuleSet  = 3
      AWSManagedRulesAmazonIpReputationList = 4
    }
    content {
      name     = rule.key
      priority = rule.value
      override_action {
        none {}
      }
      statement {
        managed_rule_group_statement {
          vendor_name = "AWS"
          name        = rule.key
        }
      }
      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = rule.key
        sampled_requests_enabled   = true
      }
    }
  }

  # 10. Rate limit login endpoint (mirrors SIEM WS-101)
  rule {
    name     = "login-rate-limit"
    priority = 10
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = var.login_rate_limit
        evaluation_window_sec = 60
        aggregate_key_type    = "IP"
        scope_down_statement {
          byte_match_statement {
            search_string         = "/login"
            positional_constraint = "CONTAINS"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "login-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  # 11. Offensive scanner user-agents (mirrors SIEM WS-006)
  rule {
    name     = "scanner-user-agents"
    priority = 11
    action {
      block {}
    }
    statement {
      regex_pattern_set_reference_statement {
        arn = aws_wafv2_regex_pattern_set.scanners.arn
        field_to_match {
          single_header {
            name = "user-agent"
          }
        }
        text_transformation {
          priority = 0
          type     = "LOWERCASE"
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "scanner-user-agents"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.name}-web-acl"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_regex_pattern_set" "scanners" {
  name  = "${var.name}-scanner-uas"
  scope = "REGIONAL"
  dynamic "regular_expression" {
    for_each = ["sqlmap", "nikto", "nuclei", "masscan", "acunetix", "wpscan|gobuster|dirbuster|ffuf"]
    content {
      regex_string = regular_expression.value
    }
  }
}

# WAF logs -> CloudWatch (forward to Splunk/Elastic with a subscription filter)
resource "aws_cloudwatch_log_group" "waf" {
  # name must start with aws-waf-logs-
  name              = "aws-waf-logs-${var.name}"
  retention_in_days = 90
}

resource "aws_wafv2_web_acl_logging_configuration" "this" {
  resource_arn            = aws_wafv2_web_acl.this.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]

  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
}

resource "aws_wafv2_web_acl_association" "alb" {
  count        = var.alb_arn == "" ? 0 : 1
  resource_arn = var.alb_arn
  web_acl_arn  = aws_wafv2_web_acl.this.arn
}
