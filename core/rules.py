"""
VellumIR — Detection Rules Engine
All 16 detection rules operating on pandas DataFrames.
Each rule is a pure function: takes DataFrame, returns list of alert dicts.
"""

import re
import pandas as pd
from datetime import datetime, timedelta, timezone


def run_all_rules(events_df):
    """
    Run all detection rules against the events DataFrame.
    Returns list of alert dicts.
    """
    if events_df.empty:
        return []

    # Ensure timestamp column is datetime
    df = events_df.copy()
    df['ts'] = pd.to_datetime(df['timestamp'], errors='coerce', utc=True)
    df = df.dropna(subset=['ts'])

    alerts = []
    alerts.extend(rule_brute_force_ssh(df))
    alerts.extend(rule_successful_brute_force(df, alerts))
    alerts.extend(rule_web_recon(df))
    alerts.extend(rule_sqli_attempt(df))
    alerts.extend(rule_malicious_user_agent(df))
    alerts.extend(rule_sensitive_endpoint(df))
    alerts.extend(rule_time_anomaly_login(df))
    alerts.extend(rule_privilege_escalation(df))
    alerts.extend(rule_new_admin_account(df))
    alerts.extend(rule_port_scan(df))
    alerts.extend(rule_reverse_shell_port(df))
    alerts.extend(rule_bulk_file_access(df))
    alerts.extend(rule_log_cleared(df))
    alerts.extend(rule_scheduled_task(df))
    alerts.extend(rule_dga_domain(df))
    alerts.extend(rule_cloud_iam_escalation(df))
    
    # NEW: Cloud-specific detection rules
    alerts.extend(rule_cloud_defense_evasion(df))
    alerts.extend(rule_cloud_failed_login_then_success(df))
    alerts.extend(rule_cloud_privilege_escalation(df))
    alerts.extend(rule_cloud_data_destruction(df))
    alerts.extend(rule_cloud_guardduty_findings(df))
    alerts.extend(rule_cloud_suspicious_network(df))

    return alerts


# ── Rule 1: Brute Force SSH ──
def rule_brute_force_ssh(df, threshold=5, window_sec=60):
    """5+ auth failures from same IP in 60 seconds → CRITICAL T1110"""
    alerts = []
    fail_df = df[df['event_type'].isin([
        'ssh_failed_login', 'failed_login', 'pam_auth_failure', 'ssh_invalid_user'
    ])].copy()

    if fail_df.empty:
        return alerts

    for ip, group in fail_df.groupby('src_ip'):
        if ip is None or pd.isna(ip):
            continue
        group = group.sort_values('ts')
        times = group['ts'].tolist()

        for i in range(len(times)):
            window_end = times[i] + timedelta(seconds=window_sec)
            window_events = [t for t in times[i:] if t <= window_end]
            if len(window_events) >= threshold:
                alerts.append({
                    'rule_name': 'brute_force_ssh',
                    'severity': 'CRITICAL',
                    'mitre_technique': 'T1110',
                    'description': f'Brute force detected: {len(window_events)} failed logins from {ip} in {window_sec}s',
                    'timestamp': times[i].isoformat(),
                    'src_ip': ip,
                    'user': group.iloc[0].get('user'),
                    'kill_chain_stage': 'Initial Access',
                    'source_events': group.index.tolist()[:10],
                })
                break  # One alert per IP
    return alerts


# ── Rule 2: Successful Brute Force ──
def rule_successful_brute_force(df, prior_alerts, window_min=30):
    """Brute force fired + success from same IP within 30min → CRITICAL T1110+T1078"""
    alerts = []
    brute_ips = {a['src_ip'] for a in prior_alerts if a['rule_name'] == 'brute_force_ssh'}
    if not brute_ips:
        return alerts

    success_df = df[df['event_type'].isin([
        'ssh_successful_login', 'successful_login'
    ])].copy()

    for ip in brute_ips:
        ip_success = success_df[success_df['src_ip'] == ip]
        if not ip_success.empty:
            brute_ts = None
            for a in prior_alerts:
                if a['rule_name'] == 'brute_force_ssh' and a['src_ip'] == ip:
                    brute_ts = pd.to_datetime(a['timestamp'])
                    break
            if brute_ts:
                for _, row in ip_success.iterrows():
                    diff = (row['ts'] - brute_ts).total_seconds()
                    if 0 <= diff <= window_min * 60:
                        alerts.append({
                            'rule_name': 'successful_brute_force',
                            'severity': 'CRITICAL',
                            'mitre_technique': 'T1110,T1078',
                            'description': f'Successful login from {ip} after brute force ({int(diff)}s later)',
                            'timestamp': row['ts'].isoformat(),
                            'src_ip': ip,
                            'user': row.get('user'),
                            'kill_chain_stage': 'Initial Access',
                            'source_events': [],
                        })
                        break
    return alerts


# ── Rule 3: Web Recon / Directory Enumeration ──
def rule_web_recon(df, threshold=50, window_min=5):
    """50+ HTTP 404 from single IP in 5min → HIGH T1595"""
    alerts = []
    r404 = df[df['event_type'] == 'http_404_not_found'].copy()
    if r404.empty:
        return alerts

    for ip, group in r404.groupby('src_ip'):
        if ip is None or pd.isna(ip):
            continue
        group = group.sort_values('ts')
        times = group['ts'].tolist()
        for i in range(len(times)):
            end = times[i] + timedelta(minutes=window_min)
            count = sum(1 for t in times[i:] if t <= end)
            if count >= threshold:
                alerts.append({
                    'rule_name': 'web_recon',
                    'severity': 'HIGH',
                    'mitre_technique': 'T1595',
                    'description': f'Directory enumeration: {count} 404s from {ip} in {window_min}min',
                    'timestamp': times[i].isoformat(),
                    'src_ip': ip,
                    'user': None,
                    'kill_chain_stage': 'Reconnaissance',
                    'source_events': group.index.tolist()[:10],
                })
                break
    return alerts


# ── Rule 4: SQL Injection Attempt ──
def rule_sqli_attempt(df):
    """URL contains UNION SELECT, OR 1=1, DROP TABLE → HIGH T1190"""
    alerts = []
    sqli = df[df['event_type'] == 'sqli_attempt'].copy()
    for _, row in sqli.iterrows():
        alerts.append({
            'rule_name': 'sqli_attempt',
            'severity': 'HIGH',
            'mitre_technique': 'T1190',
            'description': f'SQL injection attempt from {row.get("src_ip", "unknown")}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': row.get('src_ip'),
            'user': row.get('user'),
            'kill_chain_stage': 'Initial Access',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 5: Malicious User Agent ──
def rule_malicious_user_agent(df):
    """User agent matches sqlmap, nikto, masscan, nmap, Havij → HIGH T1595"""
    alerts = []
    mal_ua = df[df['event_type'] == 'malicious_user_agent'].copy()
    seen_ips = set()
    for _, row in mal_ua.iterrows():
        ip = row.get('src_ip', '')
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        alerts.append({
            'rule_name': 'malicious_user_agent',
            'severity': 'HIGH',
            'mitre_technique': 'T1595',
            'description': f'Malicious scanning tool detected from {ip}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': ip,
            'user': None,
            'kill_chain_stage': 'Reconnaissance',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 6: Sensitive Endpoint Access ──
def rule_sensitive_endpoint(df):
    """/admin, /.env, /config, /.git, /wp-admin → MEDIUM T1083"""
    alerts = []
    sens = df[df['event_type'] == 'sensitive_endpoint_access'].copy()
    seen_ips = set()
    for _, row in sens.iterrows():
        ip = row.get('src_ip', '')
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        alerts.append({
            'rule_name': 'sensitive_endpoint',
            'severity': 'MEDIUM',
            'mitre_technique': 'T1083',
            'description': f'Sensitive endpoint probing from {ip}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': ip,
            'user': None,
            'kill_chain_stage': 'Reconnaissance',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 7: Time Anomaly Login ──
def rule_time_anomaly_login(df):
    """Successful login between 00:00-05:00 UTC → MEDIUM T1078"""
    alerts = []
    logins = df[df['event_type'].isin([
        'ssh_successful_login', 'successful_login', 'cloud_login_success'
    ])].copy()

    for _, row in logins.iterrows():
        if pd.notna(row.get('ts')):
            hour = row['ts'].hour
            if 0 <= hour < 5:
                alerts.append({
                    'rule_name': 'time_anomaly_login',
                    'severity': 'MEDIUM',
                    'mitre_technique': 'T1078',
                    'description': f'Off-hours login at {row["ts"].strftime("%H:%M")} UTC by {row.get("user", "unknown")}',
                    'timestamp': row['ts'].isoformat(),
                    'src_ip': row.get('src_ip'),
                    'user': row.get('user'),
                    'kill_chain_stage': 'Valid Account',
                    'source_events': [row.name],
                })
    return alerts


# ── Rule 8: Privilege Escalation ──
def rule_privilege_escalation(df):
    """sudo -i or su root or Event 4732 within 10min of login → CRITICAL T1548"""
    alerts = []
    priv = df[df['event_type'].isin([
        'privilege_escalation_sudo', 'privilege_escalation_su',
        'user_added_to_privileged_group'
    ])].copy()

    for _, row in priv.iterrows():
        alerts.append({
            'rule_name': 'privilege_escalation',
            'severity': 'CRITICAL',
            'mitre_technique': 'T1548',
            'description': f'Privilege escalation: {row["event_type"]} by {row.get("user", "unknown")}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': row.get('src_ip'),
            'user': row.get('user'),
            'kill_chain_stage': 'Privilege Escalation',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 9: New Admin Account ──
def rule_new_admin_account(df, window_min=5):
    """Event 4720 + 4732 within 5min → CRITICAL T1136"""
    alerts = []
    created = df[df['event_type'] == 'user_account_created'].copy()
    added = df[df['event_type'] == 'user_added_to_privileged_group'].copy()

    if created.empty or added.empty:
        return alerts

    for _, c_row in created.iterrows():
        for _, a_row in added.iterrows():
            if pd.notna(c_row.get('ts')) and pd.notna(a_row.get('ts')):
                diff = abs((a_row['ts'] - c_row['ts']).total_seconds())
                if diff <= window_min * 60:
                    user = c_row.get('user') or a_row.get('user')
                    alerts.append({
                        'rule_name': 'new_admin_account',
                        'severity': 'CRITICAL',
                        'mitre_technique': 'T1136',
                        'description': f'New admin account created: {user} (created + privileged in {int(diff)}s)',
                        'timestamp': c_row['ts'].isoformat(),
                        'src_ip': c_row.get('src_ip'),
                        'user': user,
                        'kill_chain_stage': 'Persistence',
                        'source_events': [c_row.name, a_row.name],
                    })
                    break
    return alerts


# ── Rule 10: Port Scan ──
def rule_port_scan(df, threshold=20, window_sec=60):
    """Single IP to 20+ ports in 60s from firewall logs → HIGH T1046"""
    alerts = []
    fw = df[df['log_format'] == 'firewall'].copy()
    if fw.empty:
        return alerts

    for ip, group in fw.groupby('src_ip'):
        if ip is None or pd.isna(ip):
            continue
        group = group.sort_values('ts')
        # Extract destination ports from raw_line
        ports = set()
        for _, row in group.iterrows():
            port_match = re.search(r'DPT=(\d+)|:(\d+)', str(row.get('raw_line', '')))
            if port_match:
                ports.add(port_match.group(1) or port_match.group(2))

        if len(ports) >= threshold:
            times = group['ts'].tolist()
            for i in range(len(times)):
                end = times[i] + timedelta(seconds=window_sec)
                window = [t for t in times[i:] if t <= end]
                if len(window) >= threshold:
                    alerts.append({
                        'rule_name': 'port_scan',
                        'severity': 'HIGH',
                        'mitre_technique': 'T1046',
                        'description': f'Port scan: {ip} hit {len(ports)} ports in {window_sec}s',
                        'timestamp': times[i].isoformat(),
                        'src_ip': ip,
                        'user': None,
                        'kill_chain_stage': 'Reconnaissance',
                        'source_events': group.index.tolist()[:10],
                    })
                    break
    return alerts


# ── Rule 11: Reverse Shell Port ──
def rule_reverse_shell_port(df):
    """Outbound to port 4444, 1337, 31337, 9999 → CRITICAL T1059"""
    alerts = []
    rev = df[df['event_type'] == 'reverse_shell_port'].copy()
    for _, row in rev.iterrows():
        alerts.append({
            'rule_name': 'reverse_shell_port',
            'severity': 'CRITICAL',
            'mitre_technique': 'T1059',
            'description': f'Reverse shell port connection from {row.get("src_ip", "unknown")}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': row.get('src_ip'),
            'user': None,
            'kill_chain_stage': 'Initial Access',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 12: Bulk File Access ──
def rule_bulk_file_access(df, threshold=500, window_min=10):
    """500+ Event 4663 in 10min same user → HIGH T1005"""
    alerts = []
    fa = df[df['event_type'] == 'file_access'].copy()
    if fa.empty:
        return alerts

    for user, group in fa.groupby('user'):
        if user is None or pd.isna(user):
            continue
        group = group.sort_values('ts')
        times = group['ts'].tolist()
        for i in range(len(times)):
            end = times[i] + timedelta(minutes=window_min)
            count = sum(1 for t in times[i:] if t <= end)
            if count >= threshold:
                alerts.append({
                    'rule_name': 'bulk_file_access',
                    'severity': 'HIGH',
                    'mitre_technique': 'T1005',
                    'description': f'Bulk file access: {count} files by {user} in {window_min}min',
                    'timestamp': times[i].isoformat(),
                    'src_ip': group.iloc[0].get('src_ip'),
                    'user': user,
                    'kill_chain_stage': 'Collection',
                    'source_events': group.index.tolist()[:10],
                })
                break
    return alerts


# ── Rule 13: Log Cleared ──
def rule_log_cleared(df):
    """Event 1102 → CRITICAL T1070.001"""
    alerts = []
    cleared = df[df['event_type'] == 'audit_log_cleared'].copy()
    for _, row in cleared.iterrows():
        alerts.append({
            'rule_name': 'log_cleared',
            'severity': 'CRITICAL',
            'mitre_technique': 'T1070.001',
            'description': f'Audit log cleared on {row.get("hostname", "unknown")}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': row.get('src_ip'),
            'user': row.get('user'),
            'kill_chain_stage': 'Privilege Escalation',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 14: Scheduled Task Created ──
def rule_scheduled_task(df):
    """Event 4698 → HIGH T1053"""
    alerts = []
    tasks = df[df['event_type'] == 'scheduled_task_created'].copy()
    for _, row in tasks.iterrows():
        alerts.append({
            'rule_name': 'scheduled_task',
            'severity': 'HIGH',
            'mitre_technique': 'T1053',
            'description': f'Scheduled task created by {row.get("user", "unknown")} on {row.get("hostname", "unknown")}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': row.get('src_ip'),
            'user': row.get('user'),
            'kill_chain_stage': 'Persistence',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 15: DGA Domain ──
def rule_dga_domain(df):
    """DNS entropy > 3.5 and length > 12 → MEDIUM T1568"""
    alerts = []
    dga = df[df['event_type'] == 'dga_domain'].copy()
    seen = set()
    for _, row in dga.iterrows():
        raw = row.get('raw_line', '')
        if raw not in seen:
            seen.add(raw)
            alerts.append({
                'rule_name': 'dga_domain',
                'severity': 'MEDIUM',
                'mitre_technique': 'T1568',
                'description': f'Possible DGA domain detected from {row.get("src_ip", "unknown")}',
                'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
                'src_ip': row.get('src_ip'),
                'user': None,
                'kill_chain_stage': 'Reconnaissance',
                'source_events': [row.name],
            })
    return alerts


# ── Rule 16: Cloud IAM Escalation ──
def rule_cloud_iam_escalation(df, window_min=10):
    """IAM policy attached + AssumeRole same user within 10min → CRITICAL T1078.004"""
    alerts = []
    iam_attach = df[df['event_type'].str.contains('iam.*attach|iam.*put', case=False, na=False, regex=True)].copy()
    assume = df[df['event_type'].str.contains('AssumeRole', case=False, na=False)].copy()

    if iam_attach.empty or assume.empty:
        return alerts

    for _, att_row in iam_attach.iterrows():
        user = att_row.get('user')
        if not user:
            continue
        user_assume = assume[assume['user'] == user]
        for _, a_row in user_assume.iterrows():
            if pd.notna(att_row.get('ts')) and pd.notna(a_row.get('ts')):
                diff = abs((a_row['ts'] - att_row['ts']).total_seconds())
                if diff <= window_min * 60:
                    alerts.append({
                        'rule_name': 'cloud_iam_escalation',
                        'severity': 'CRITICAL',
                        'mitre_technique': 'T1078.004',
                        'description': f'Cloud IAM escalation by {user}: policy attach + AssumeRole in {int(diff)}s',
                        'timestamp': att_row['ts'].isoformat(),
                        'src_ip': att_row.get('src_ip'),
                        'user': user,
                        'kill_chain_stage': 'Privilege Escalation',
                        'source_events': [att_row.name, a_row.name],
                    })
                    break
    return alerts


# ══════════════════════════════════════════════════════════════════════════════
# NEW CLOUD-SPECIFIC DETECTION RULES (Added - Do not modify existing rules above)
# ══════════════════════════════════════════════════════════════════════════════

# ── Rule 17: Cloud Defense Evasion ──
def rule_cloud_defense_evasion(df):
    """Detect attempts to disable logging/monitoring → CRITICAL T1562.008"""
    alerts = []
    evasion_patterns = [
        'StopLogging', 'DeleteTrail', 'DeleteLog', 'PutBucketPublicAccessBlock',
        'DisableLogging', 'UpdateTrail', 'DeleteFlowLogs'
    ]
    
    for pattern in evasion_patterns:
        matches = df[df['event_type'].str.contains(pattern, case=False, na=False)]
        for _, row in matches.iterrows():
            alerts.append({
                'rule_name': 'cloud_defense_evasion',
                'severity': 'CRITICAL',
                'mitre_technique': 'T1562.008',
                'description': f'Cloud defense evasion: {pattern} by {row.get("user", "unknown")}',
                'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
                'src_ip': row.get('src_ip'),
                'user': row.get('user'),
                'kill_chain_stage': 'Defense Evasion',
                'source_events': [row.name],
            })
    return alerts


# ── Rule 18: Cloud Failed Login Then Success ──
def rule_cloud_failed_login_then_success(df, window_min=10):
    """Multiple cloud login failures followed by success → HIGH T1110"""
    alerts = []
    
    # Find failed logins
    failed = df[df['event_type'].str.contains('cloud_login_failure|ConsoleLogin.*Failure', case=False, na=False, regex=True)].copy()
    success = df[df['event_type'].str.contains('cloud_login_success|ConsoleLogin.*Success', case=False, na=False, regex=True)].copy()
    
    if failed.empty or success.empty:
        return alerts
    
    # Group by user
    for user, fail_group in failed.groupby('user'):
        if user is None or pd.isna(user):
            continue
        
        # Check if there are 2+ failures
        if len(fail_group) < 2:
            continue
            
        # Check for success within window
        user_success = success[success['user'] == user]
        for _, s_row in user_success.iterrows():
            for _, f_row in fail_group.iterrows():
                if pd.notna(f_row.get('ts')) and pd.notna(s_row.get('ts')):
                    diff = (s_row['ts'] - f_row['ts']).total_seconds()
                    if 0 <= diff <= window_min * 60:
                        alerts.append({
                            'rule_name': 'cloud_failed_login_then_success',
                            'severity': 'HIGH',
                            'mitre_technique': 'T1110',
                            'description': f'Cloud brute force: {len(fail_group)} failures then success for {user}',
                            'timestamp': s_row['ts'].isoformat(),
                            'src_ip': s_row.get('src_ip'),
                            'user': user,
                            'kill_chain_stage': 'Initial Access',
                            'source_events': [s_row.name],
                        })
                        break
                break
    return alerts


# ── Rule 19: Cloud Privilege Escalation ──
def rule_cloud_privilege_escalation(df):
    """Detect IAM privilege escalation actions → HIGH T1078.004"""
    alerts = []
    priv_patterns = [
        'CreateAccessKey', 'AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy',
        'PutUserPolicy', 'PutRolePolicy', 'PutGroupPolicy', 'CreateRole',
        'SetIAMPolicy', 'WriteRoleAssignment', 'CreateServiceAccount'
    ]
    
    for pattern in priv_patterns:
        matches = df[df['event_type'].str.contains(pattern, case=False, na=False)]
        for _, row in matches.iterrows():
            alerts.append({
                'rule_name': 'cloud_privilege_escalation',
                'severity': 'HIGH',
                'mitre_technique': 'T1078.004',
                'description': f'Cloud privilege escalation: {pattern} by {row.get("user", "unknown")}',
                'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
                'src_ip': row.get('src_ip'),
                'user': row.get('user'),
                'kill_chain_stage': 'Privilege Escalation',
                'source_events': [row.name],
            })
    return alerts


# ── Rule 20: Cloud Data Destruction ──
def rule_cloud_data_destruction(df):
    """Detect data destruction attempts → CRITICAL T1485"""
    alerts = []
    destruction_patterns = [
        'DeleteBucket', 'DeleteObject', 'DeleteVolume', 'DeleteSnapshot',
        'DeleteKeyVault', 'DestroyCryptoKeyVersion', 'DeleteDatabase'
    ]
    
    for pattern in destruction_patterns:
        matches = df[df['event_type'].str.contains(pattern, case=False, na=False)]
        for _, row in matches.iterrows():
            alerts.append({
                'rule_name': 'cloud_data_destruction',
                'severity': 'CRITICAL',
                'mitre_technique': 'T1485',
                'description': f'Data destruction attempt: {pattern} by {row.get("user", "unknown")}',
                'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
                'src_ip': row.get('src_ip'),
                'user': row.get('user'),
                'kill_chain_stage': 'Impact',
                'source_events': [row.name],
            })
    return alerts


# ── Rule 21: GuardDuty Findings ──
def rule_cloud_guardduty_findings(df):
    """Detect GuardDuty security findings → Severity based on finding type"""
    alerts = []
    guardduty = df[df['event_type'].str.contains('GuardDuty|Finding', case=False, na=False)].copy()
    
    for _, row in guardduty.iterrows():
        raw = str(row.get('raw_line', ''))
        
        # Determine severity based on finding type
        severity = 'HIGH'
        if 'Brute' in raw or 'Unauthorized' in raw:
            severity = 'CRITICAL'
        elif 'Recon' in raw or 'Portscan' in raw:
            severity = 'HIGH'
        
        alerts.append({
            'rule_name': 'cloud_guardduty_finding',
            'severity': severity,
            'mitre_technique': 'T1595',
            'description': f'GuardDuty finding detected from {row.get("src_ip", "unknown")}',
            'timestamp': row['ts'].isoformat() if pd.notna(row.get('ts')) else '',
            'src_ip': row.get('src_ip'),
            'user': row.get('user'),
            'kill_chain_stage': 'Reconnaissance',
            'source_events': [row.name],
        })
    return alerts


# ── Rule 22: Cloud Suspicious Network Activity ──
def rule_cloud_suspicious_network(df, threshold=5, window_sec=60):
    """Multiple VPC flow log rejections → MEDIUM T1046"""
    alerts = []
    
    # Find VPC flow logs with REJECT action
    vpc_reject = df[df['event_type'].str.contains('FlowLog', case=False, na=False)].copy()
    vpc_reject = vpc_reject[vpc_reject['raw_line'].str.contains('REJECT', case=False, na=False)]
    
    if vpc_reject.empty:
        return alerts
    
    # Group by source IP
    for ip, group in vpc_reject.groupby('src_ip'):
        if ip is None or pd.isna(ip):
            continue
        
        group = group.sort_values('ts')
        times = group['ts'].tolist()
        
        for i in range(len(times)):
            window_end = times[i] + timedelta(seconds=window_sec)
            window_events = [t for t in times[i:] if t <= window_end]
            if len(window_events) >= threshold:
                alerts.append({
                    'rule_name': 'cloud_suspicious_network',
                    'severity': 'MEDIUM',
                    'mitre_technique': 'T1046',
                    'description': f'Suspicious network activity: {len(window_events)} rejected connections from {ip}',
                    'timestamp': times[i].isoformat(),
                    'src_ip': ip,
                    'user': None,
                    'kill_chain_stage': 'Reconnaissance',
                    'source_events': group.index.tolist()[:10],
                })
                break
    return alerts
