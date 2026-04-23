"""
VellumIR — Correlation Engine
Groups events by src_ip within 30-minute sliding windows into attacker sessions.
Maps session event sequences to kill-chain stages.
Sessions crossing 3+ stages → CRITICAL Attack Chain alert.
"""

import pandas as pd
from datetime import timedelta


# Kill-chain stage mapping based on event types
STAGE_MAP = {
    'Reconnaissance': [
        'http_404_not_found', 'malicious_user_agent', 'sensitive_endpoint_access',
        'dns_query', 'dga_domain', 'suspicious_tld_query', 'web_recon',
    ],
    'Initial Access': [
        'sqli_attempt', 'ssh_failed_login', 'failed_login', 'ssh_invalid_user',
        'pam_auth_failure', 'cloud_login_failure', 'http_401_unauthorized',
    ],
    'Valid Account': [
        'ssh_successful_login', 'successful_login', 'cloud_login_success',
        'explicit_credential_login',
    ],
    'Persistence': [
        'scheduled_task_created', 'service_installed', 'user_account_created',
        'user_added_to_group',
    ],
    'Privilege Escalation': [
        'privilege_escalation_sudo', 'privilege_escalation_su',
        'user_added_to_privileged_group', 'sudo_command', 'su_session',
        'audit_log_cleared',
    ],
    'Lateral Movement': [
        'explicit_credential_login',
    ],
    'Collection': [
        'file_access', 'bulk_file_access',
    ],
    'Exfiltration': [
        'reverse_shell_port',
    ],
}


def correlate_events(events_df, window_minutes=30):
    """
    Correlate events into attacker sessions.

    Groups all events by src_ip within 30-minute sliding windows.
    Maps each session's event types to kill-chain stages.
    Sessions crossing 3+ stages get CRITICAL Attack Chain alert.

    Returns: list of session dicts
    """
    if events_df.empty:
        return []

    df = events_df.copy()
    df['ts'] = pd.to_datetime(df['timestamp'], errors='coerce', utc=True)
    df = df.dropna(subset=['ts'])
    df = df[df['src_ip'].notna() & (df['src_ip'] != '')]

    if df.empty:
        return []

    sessions = []

    for ip, group in df.groupby('src_ip'):
        group = group.sort_values('ts')
        ip_sessions = _create_sessions(group, ip, window_minutes)
        sessions.extend(ip_sessions)

    return sessions


def _create_sessions(group, ip, window_minutes):
    """Create sessions from a group of events for one IP."""
    sessions = []
    events = group.to_dict('records')

    if not events:
        return sessions

    current_session = {
        'src_ip': ip,
        'events': [events[0]],
        'start_time': events[0]['ts'],
        'end_time': events[0]['ts'],
    }

    for event in events[1:]:
        gap = (event['ts'] - current_session['end_time']).total_seconds()

        if gap <= window_minutes * 60:
            current_session['events'].append(event)
            current_session['end_time'] = event['ts']
        else:
            # Finalize current session
            session = _finalize_session(current_session)
            if session:
                sessions.append(session)
            # Start new session
            current_session = {
                'src_ip': ip,
                'events': [event],
                'start_time': event['ts'],
                'end_time': event['ts'],
            }

    # Finalize last session
    session = _finalize_session(current_session)
    if session:
        sessions.append(session)

    return sessions


def _finalize_session(session_data):
    """Finalize a session with stage mapping and severity."""
    events = session_data['events']
    if not events:
        return None

    # Extract event types
    event_types = [e.get('event_type', '') for e in events]

    # Map to kill-chain stages
    stages = _map_stages(event_types)

    # Determine overall severity
    severity = _calculate_severity(stages, events)

    # Create event summaries for storage (avoid storing full events)
    event_summaries = []
    for e in events[:50]:  # Limit to 50 events per session
        event_summaries.append({
            'timestamp': e.get('ts', e.get('timestamp', '')),
            'event_type': e.get('event_type', ''),
            'severity': e.get('severity', 'INFO'),
            'user': e.get('user'),
        })
    # Convert timestamps to strings for JSON
    for es in event_summaries:
        if hasattr(es['timestamp'], 'isoformat'):
            es['timestamp'] = es['timestamp'].isoformat()

    return {
        'src_ip': session_data['src_ip'],
        'start_time': session_data['start_time'].isoformat() if hasattr(session_data['start_time'], 'isoformat') else str(session_data['start_time']),
        'end_time': session_data['end_time'].isoformat() if hasattr(session_data['end_time'], 'isoformat') else str(session_data['end_time']),
        'event_count': len(events),
        'stages': stages,
        'overall_severity': severity,
        'events': event_summaries,
    }


def _map_stages(event_types):
    """Map a list of event types to kill-chain stages."""
    stages = []
    for stage, patterns in STAGE_MAP.items():
        for et in event_types:
            if et in patterns:
                if stage not in stages:
                    stages.append(stage)
                break
    return stages


def _calculate_severity(stages, events):
    """Calculate overall session severity."""
    # 3+ stages = CRITICAL attack chain
    if len(stages) >= 3:
        return 'CRITICAL'

    # Check individual event severities
    severities = [e.get('severity', 'INFO') for e in events]
    severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1, 'INFO': 0}

    max_sev = max(severity_order.get(s, 0) for s in severities)
    reverse = {v: k for k, v in severity_order.items()}
    return reverse.get(max_sev, 'INFO')


def generate_attack_chain_alerts(sessions):
    """
    Generate Attack Chain alerts for sessions crossing 3+ kill-chain stages.
    Returns list of alert dicts.
    """
    alerts = []
    for session in sessions:
        if len(session.get('stages', [])) >= 3:
            stages_str = ' → '.join(session['stages'])
            alerts.append({
                'rule_name': 'attack_chain',
                'severity': 'CRITICAL',
                'mitre_technique': 'Multiple',
                'description': f'Attack chain detected from {session["src_ip"]}: {stages_str}',
                'timestamp': session['start_time'],
                'src_ip': session['src_ip'],
                'user': None,
                'kill_chain_stage': stages_str,
                'source_events': [],
            })
    return alerts
