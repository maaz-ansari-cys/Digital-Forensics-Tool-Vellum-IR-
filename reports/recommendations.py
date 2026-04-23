"""
VellumIR — Recommendations Engine
Generates actionable remediation recommendations based on detected threats.
"""

# Recommendation templates for each detection rule
RULE_RECOMMENDATIONS = {
    'brute_force_ssh': [
        {'action': 'Block source IP {src_ip} at firewall perimeter', 'priority': 'CRITICAL', 'category': 'Network'},
        {'action': 'Reset credentials for user {user}', 'priority': 'HIGH', 'category': 'Identity'},
        {'action': 'Enable multi-factor authentication (MFA) for SSH access', 'priority': 'HIGH', 'category': 'Identity'},
        {'action': 'Implement rate limiting on SSH authentication endpoints', 'priority': 'MEDIUM', 'category': 'System'},
    ],
    'successful_brute_force': [
        {'action': 'Immediately reset credentials for user {user}', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Block source IP {src_ip} and investigate all activity from this address', 'priority': 'CRITICAL', 'category': 'Network'},
        {'action': 'Review all actions performed by user {user} after successful login', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Enable session monitoring and alerting for user {user}', 'priority': 'HIGH', 'category': 'Identity'},
    ],
    'web_recon': [
        {'action': 'Block source IP {src_ip} performing reconnaissance scanning', 'priority': 'HIGH', 'category': 'Network'},
        {'action': 'Implement Web Application Firewall (WAF) rules to detect scanning', 'priority': 'MEDIUM', 'category': 'Application'},
        {'action': 'Review web server logs for successful exploitation attempts', 'priority': 'HIGH', 'category': 'Application'},
    ],
    'sqli_attempt': [
        {'action': 'Block source IP {src_ip} immediately', 'priority': 'CRITICAL', 'category': 'Network'},
        {'action': 'Patch SQL injection vulnerability in application', 'priority': 'CRITICAL', 'category': 'Application'},
        {'action': 'Implement parameterized queries and input validation', 'priority': 'HIGH', 'category': 'Application'},
        {'action': 'Review database logs for unauthorized data access', 'priority': 'HIGH', 'category': 'Application'},
    ],
    'malicious_user_agent': [
        {'action': 'Block source IP {src_ip} using automated attack tools', 'priority': 'HIGH', 'category': 'Network'},
        {'action': 'Implement user-agent filtering at WAF or load balancer', 'priority': 'MEDIUM', 'category': 'Network'},
    ],
    'sensitive_endpoint_access': [
        {'action': 'Review access controls for sensitive endpoints', 'priority': 'HIGH', 'category': 'Application'},
        {'action': 'Implement IP whitelisting for administrative interfaces', 'priority': 'HIGH', 'category': 'Network'},
        {'action': 'Enable additional authentication for sensitive paths', 'priority': 'MEDIUM', 'category': 'Identity'},
    ],
    'time_anomaly_login': [
        {'action': 'Investigate login from user {user} during unusual hours', 'priority': 'HIGH', 'category': 'Identity'},
        {'action': 'Implement time-based access controls for sensitive accounts', 'priority': 'MEDIUM', 'category': 'Identity'},
    ],
    'privilege_escalation': [
        {'action': 'Audit sudo configuration and remove unnecessary privileges', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Review all actions by user {user} for unauthorized changes', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Enable sudo command logging and real-time alerting', 'priority': 'HIGH', 'category': 'System'},
        {'action': 'Implement least privilege principle for all user accounts', 'priority': 'HIGH', 'category': 'Identity'},
    ],
    'privilege_escalation_sudo': [
        {'action': 'Audit sudo configuration and remove unnecessary privileges', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Review all actions by user {user} for unauthorized changes', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Enable sudo command logging and real-time alerting', 'priority': 'HIGH', 'category': 'System'},
    ],
    'privilege_escalation_su': [
        {'action': 'Restrict su command access to authorized administrators only', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Review all actions by user {user} after privilege escalation', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Implement PAM controls to limit su usage', 'priority': 'HIGH', 'category': 'System'},
    ],
    'new_admin_account': [
        {'action': 'Verify legitimacy of new admin account {user}', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Disable account {user} if unauthorized', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Review all activity performed by account {user}', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Implement approval workflow for privileged account creation', 'priority': 'HIGH', 'category': 'Identity'},
    ],
    'port_scan': [
        {'action': 'Block source IP {src_ip} performing port scanning', 'priority': 'HIGH', 'category': 'Network'},
        {'action': 'Review firewall rules to minimize exposed services', 'priority': 'MEDIUM', 'category': 'Network'},
        {'action': 'Implement intrusion detection system (IDS) for scan detection', 'priority': 'MEDIUM', 'category': 'Network'},
    ],
    'reverse_shell_port': [
        {'action': 'Immediately isolate system {hostname} from network', 'priority': 'CRITICAL', 'category': 'Network'},
        {'action': 'Block outbound connections to IP {dst_ip} on port {port}', 'priority': 'CRITICAL', 'category': 'Network'},
        {'action': 'Perform full forensic analysis of compromised system', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Implement egress filtering to block reverse shell ports', 'priority': 'HIGH', 'category': 'Network'},
    ],
    'bulk_file_access': [
        {'action': 'Investigate bulk file access by user {user}', 'priority': 'HIGH', 'category': 'Identity'},
        {'action': 'Implement data loss prevention (DLP) controls', 'priority': 'MEDIUM', 'category': 'System'},
        {'action': 'Enable file access auditing and alerting', 'priority': 'MEDIUM', 'category': 'System'},
    ],
    'log_cleared': [
        {'action': 'Investigate log clearing event on system {hostname}', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Review backup logs for deleted evidence', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Implement centralized logging with write-once storage', 'priority': 'HIGH', 'category': 'System'},
        {'action': 'Restrict log file permissions to prevent tampering', 'priority': 'HIGH', 'category': 'System'},
    ],
    'scheduled_task': [
        {'action': 'Review scheduled task created on system {hostname}', 'priority': 'HIGH', 'category': 'System'},
        {'action': 'Disable suspicious scheduled task if unauthorized', 'priority': 'HIGH', 'category': 'System'},
        {'action': 'Implement approval workflow for scheduled task creation', 'priority': 'MEDIUM', 'category': 'System'},
    ],
    'dga_domain': [
        {'action': 'Block DNS queries to domain {domain}', 'priority': 'CRITICAL', 'category': 'Network'},
        {'action': 'Investigate system {hostname} for malware infection', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Implement DNS filtering to block algorithmically generated domains', 'priority': 'HIGH', 'category': 'Network'},
    ],
    'cloud_iam_escalation': [
        {'action': 'Review IAM policy changes by user {user}', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Revert unauthorized IAM privilege escalations', 'priority': 'CRITICAL', 'category': 'Identity'},
        {'action': 'Enable CloudTrail logging and alerting for IAM changes', 'priority': 'HIGH', 'category': 'Identity'},
        {'action': 'Implement least privilege for cloud IAM roles', 'priority': 'HIGH', 'category': 'Identity'},
    ],
    'attack_chain': [
        {'action': 'Isolate system and block all traffic from IP {src_ip}', 'priority': 'CRITICAL', 'category': 'Network'},
        {'action': 'Perform full incident response and forensic analysis', 'priority': 'CRITICAL', 'category': 'System'},
        {'action': 'Review all systems for lateral movement indicators', 'priority': 'CRITICAL', 'category': 'Network'},
    ],
}


def generate_recommendations(alerts, sessions, iocs):
    """
    Generate actionable remediation recommendations.
    
    Args:
        alerts: List of alert dicts
        sessions: List of correlated session dicts
        iocs: List of IOC dicts
    
    Returns:
        list: List of recommendation dicts sorted by priority
    """
    recommendations = []
    seen_actions = set()
    
    # Process each alert
    for alert in alerts:
        rule_name = alert.get('rule_name', '')
        
        if rule_name in RULE_RECOMMENDATIONS:
            templates = RULE_RECOMMENDATIONS[rule_name]
            
            for template in templates:
                # Substitute dynamic values
                action = _substitute_placeholders(
                    template['action'],
                    alert
                )
                
                # Deduplicate
                if action not in seen_actions:
                    seen_actions.add(action)
                    
                    recommendations.append({
                        'priority': template['priority'],
                        'category': template['category'],
                        'action': action,
                        'rationale': _generate_rationale(alert, rule_name),
                        'mitre_technique': alert.get('mitre_technique', ''),
                        'automated': _can_automate(action)
                    })
    
    # Add session-based recommendations
    for session in sessions:
        if len(session.get('stages', [])) >= 3:
            action = f"Isolate system and block all traffic from IP {session.get('src_ip')}"
            if action not in seen_actions:
                seen_actions.add(action)
                recommendations.append({
                    'priority': 'CRITICAL',
                    'category': 'Network',
                    'action': action,
                    'rationale': 'Multi-stage attack chain detected across kill-chain phases',
                    'mitre_technique': 'Multiple',
                    'automated': False
                })
    
    # Add IOC-based recommendations
    for ioc in iocs:
        if ioc.get('severity') in ['CRITICAL', 'HIGH']:
            action = f"Block IOC: {ioc.get('value')} ({ioc.get('ioc_type')})"
            if action not in seen_actions:
                seen_actions.add(action)
                recommendations.append({
                    'priority': ioc.get('severity'),
                    'category': 'Network',
                    'action': action,
                    'rationale': 'Known malicious indicator detected in network traffic',
                    'mitre_technique': '',
                    'automated': True
                })
    
    # Sort by priority
    priority_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
    recommendations.sort(key=lambda r: priority_order.get(r['priority'], 0), reverse=True)
    
    return recommendations


def _substitute_placeholders(template, alert):
    """Substitute placeholders in action template with actual values."""
    action = template
    
    replacements = {
        '{src_ip}': alert.get('src_ip', 'unknown'),
        '{dst_ip}': alert.get('dst_ip', 'unknown'),
        '{user}': alert.get('user', 'unknown'),
        '{hostname}': alert.get('hostname', 'unknown'),
        '{domain}': alert.get('domain', 'unknown'),
        '{port}': str(alert.get('port', 'unknown'))
    }
    
    for placeholder, value in replacements.items():
        if placeholder in action and value and value != 'unknown':
            action = action.replace(placeholder, value)
        elif placeholder in action:
            # Remove placeholder if no value available
            action = action.replace(placeholder, '[value not available]')
    
    return action


def _generate_rationale(alert, rule_name):
    """Generate rationale text for recommendation."""
    severity = alert.get('severity', 'MEDIUM')
    description = alert.get('description', '')
    
    rationale_map = {
        'brute_force_ssh': 'Brute force attack detected - immediate action required to prevent account compromise',
        'successful_brute_force': 'Successful brute force attack - account has been compromised',
        'web_recon': 'Web reconnaissance activity indicates preparation for attack',
        'sqli_attempt': 'SQL injection attempt detected - application vulnerability requires immediate patching',
        'privilege_escalation': 'Privilege escalation detected - attacker may have gained elevated access',
        'new_admin_account': 'Unauthorized admin account creation - potential persistence mechanism',
        'port_scan': 'Port scanning activity indicates network reconnaissance',
        'reverse_shell_port': 'Reverse shell connection detected - system is compromised',
        'log_cleared': 'Log tampering detected - attacker attempting to hide tracks',
        'attack_chain': 'Multi-stage attack chain detected - coordinated attack in progress'
    }
    
    return rationale_map.get(rule_name, f'{severity} severity alert: {description}')


def _can_automate(action):
    """Determine if action can be automated."""
    automated_keywords = ['block', 'disable', 'reset password']
    manual_keywords = ['review', 'investigate', 'audit', 'verify', 'implement']
    
    action_lower = action.lower()
    
    for keyword in manual_keywords:
        if keyword in action_lower:
            return False
    
    for keyword in automated_keywords:
        if keyword in action_lower:
            return True
    
    return False
