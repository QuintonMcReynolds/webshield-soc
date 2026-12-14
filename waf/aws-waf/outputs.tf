output "web_acl_arn" {
  value = aws_wafv2_web_acl.this.arn
}

output "blocklist_ip_set_id" {
  description = "Set as WAF_IP_SET_ID for the SOAR playbook"
  value       = aws_wafv2_ip_set.blocklist.id
}

output "blocklist_ip_set_name" {
  description = "Set as WAF_IP_SET_NAME for the SOAR playbook"
  value       = aws_wafv2_ip_set.blocklist.name
}
