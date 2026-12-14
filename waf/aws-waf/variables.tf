variable "name" {
  description = "Prefix for all WAF resources"
  type        = string
  default     = "webshield"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "alb_arn" {
  description = "ARN of the Application Load Balancer to protect (empty = don't associate)"
  type        = string
  default     = ""
}

variable "login_rate_limit" {
  description = "Max requests per IP to /login per 60s window before blocking"
  type        = number
  default     = 100
}
