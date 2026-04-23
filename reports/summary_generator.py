"""
VellumIR — Executive Summary Generator
Automatically generates executive summaries for forensic reports.
"""

from datetime import datetime
from collections import Counter


def generate_executive_summary(case, events, alerts, sessions, iocs):
    """
    Generate executive summary from case analysis data.
    
    Args:
        case: Case metadata dict
        events: List of normalized event dicts
        alerts: List of alert dicts
        sessions: List of correlated session dicts
        iocs: List of IOC dicts
    
    Returns:
        dict: Executive summary with summary_text and metadata
    """
    if not events:
        raise ValueError("Cannot generate summary: no events found")
    
    # Calculate severity distribution
    severity_counts = Counter(a.get('severity', 'INFO') for a in alerts)
    critical_count = severity_counts.get('CRITICAL', 0)
    high_count = severity_counts.get('HIGH', 0)
    medium_count = severity_counts.get('MEDIUM', 0)
    
    # Extract top attacker IPs
    ip_counts = Counter(e.get('src_ip') for e in events if e.get('src_ip'))
    top_ips = [(ip, count) for ip, count in ip_counts.most_common(5)]
    
    # Identify compromised users
    compromised_users = set()
    for alert in alerts:
        if alert.get('rule_name') in ['successful_brute_force', 'privilege_escalation', 
                                       'new_admin_account', 'privilege_escalation_sudo',
                                       'privilege_escalation_su']:
            if alert.get('user'):
                compromised_users.add(alert['user'])
    
    # Extract targeted systems
    hostname_counts = Counter(e.get('hostname') for e in events if e.get('hostname'))
    targeted_systems = [host for host, count in hostname_counts.most_common(5)]
    
    # Calculate timeline
    timestamps = [e.get('timestamp') for e in events if e.get('timestamp')]
    if timestamps:
        timeline_start = min(timestamps)
        timeline_end = max(timestamps)
        # Simple duration calculation (string comparison works for ISO format)
        try:
            start_dt = datetime.fromisoformat(timeline_start.replace('Z', '+00:00'))
            end_dt = datetime.fromisoformat(timeline_end.replace('Z', '+00:00'))
            duration_hours = (end_dt - start_dt).total_seconds() / 3600
        except:
            duration_hours = 0
    else:
        timeline_start = "Unknown"
        timeline_end = "Unknown"
        duration_hours = 0
    
    # Extract attack patterns from sessions
    attack_patterns = set()
    for session in sessions:
        for stage in session.get('stages', []):
            attack_patterns.add(stage)
    
    # Extract MITRE techniques
    mitre_techniques = set(a.get('mitre_technique') for a in alerts 
                          if a.get('mitre_technique') and a.get('mitre_technique') != '-')
    
    # Generate prose summary
    summary_text = _construct_summary_text(
        case, len(events), len(alerts), critical_count, high_count, medium_count,
        top_ips, list(compromised_users), targeted_systems,
        timeline_start, timeline_end, duration_hours,
        list(attack_patterns), list(mitre_techniques), len(sessions), len(iocs)
    )
    
    return {
        'case_id': case.get('case_id'),
        'total_events': len(events),
        'total_alerts': len(alerts),
        'critical_alerts': critical_count,
        'high_alerts': high_count,
        'medium_alerts': medium_count,
        'top_attacker_ips': top_ips,
        'compromised_users': list(compromised_users),
        'targeted_systems': targeted_systems,
        'timeline_start': timeline_start,
        'timeline_end': timeline_end,
        'duration_hours': round(duration_hours, 1),
        'attack_patterns': list(attack_patterns),
        'mitre_techniques': list(mitre_techniques),
        'summary_text': summary_text
    }


def _construct_summary_text(case, total_events, total_alerts, critical_count, high_count, 
                            medium_count, top_ips, compromised_users, targeted_systems,
                            timeline_start, timeline_end, duration_hours, attack_patterns,
                            mitre_techniques, session_count, ioc_count):
    """Construct human-readable summary prose."""
    
    paragraphs = []
    
    # Paragraph 1: Overview
    case_name = case.get('case_name', 'Unknown Case')
    analyst = case.get('analyst_name', 'Unknown Analyst')
    
    severity_summary = []
    if critical_count > 0:
        severity_summary.append(f"{critical_count} CRITICAL")
    if high_count > 0:
        severity_summary.append(f"{high_count} HIGH")
    if medium_count > 0:
        severity_summary.append(f"{medium_count} MEDIUM")
    
    severity_text = ", ".join(severity_summary) if severity_summary else "no significant"
    
    p1 = (f"Investigation of case '{case_name}' by analyst {analyst} analyzed {total_events:,} "
          f"forensic events spanning {duration_hours:.1f} hours. Analysis generated {total_alerts} "
          f"security alerts with {severity_text} severity findings.")
    paragraphs.append(p1)
    
    # Paragraph 2: Attacker activity
    if top_ips:
        top_ip = top_ips[0][0]
        top_count = top_ips[0][1]
        
        attacker_text = f"Primary attacker activity originated from IP {top_ip} with {top_count:,} events"
        
        if len(top_ips) > 1:
            other_ips = ", ".join([ip for ip, _ in top_ips[1:3]])
            attacker_text += f". Additional suspicious activity detected from {other_ips}"
        
        attacker_text += "."
        
        if compromised_users:
            users_text = ", ".join(list(compromised_users)[:3])
            attacker_text += f" Compromised or targeted user accounts: {users_text}."
        
        paragraphs.append(attacker_text)
    
    # Paragraph 3: Attack patterns and techniques
    if attack_patterns or mitre_techniques:
        pattern_text = "Attack chain analysis revealed "
        
        if attack_patterns:
            patterns_list = ", ".join(list(attack_patterns)[:5])
            pattern_text += f"progression through kill-chain stages: {patterns_list}. "
        
        if mitre_techniques:
            techniques_list = ", ".join(list(mitre_techniques)[:5])
            pattern_text += f"MITRE ATT&CK techniques detected: {techniques_list}."
        
        if session_count > 0:
            pattern_text += f" Correlation engine identified {session_count} distinct attacker sessions."
        
        paragraphs.append(pattern_text)
    
    # Paragraph 4: IOCs and recommendations
    if ioc_count > 0 or targeted_systems:
        final_text = ""
        
        if ioc_count > 0:
            final_text += f"Analysis identified {ioc_count} indicators of compromise (IOCs) requiring immediate attention. "
        
        if targeted_systems:
            systems_text = ", ".join(targeted_systems[:3])
            final_text += f"Most targeted systems: {systems_text}. "
        
        final_text += "Immediate remediation actions recommended to contain threat and prevent lateral movement."
        paragraphs.append(final_text)
    
    return " ".join(paragraphs)
