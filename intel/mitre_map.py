"""
VellumIR — MITRE ATT&CK Mapping
Technique ID to name, tactic, and URL mapping for all techniques used in detection rules.
"""

MITRE_TECHNIQUES = {
    'T1110': {
        'name': 'Brute Force',
        'tactic': 'Credential Access',
        'url': 'https://attack.mitre.org/techniques/T1110/',
        'description': 'Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.',
    },
    'T1078': {
        'name': 'Valid Accounts',
        'tactic': 'Defense Evasion, Persistence, Privilege Escalation, Initial Access',
        'url': 'https://attack.mitre.org/techniques/T1078/',
        'description': 'Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.',
    },
    'T1078.004': {
        'name': 'Valid Accounts: Cloud Accounts',
        'tactic': 'Defense Evasion, Persistence, Privilege Escalation, Initial Access',
        'url': 'https://attack.mitre.org/techniques/T1078/004/',
        'description': 'Adversaries may obtain and abuse credentials of a cloud account.',
    },
    'T1595': {
        'name': 'Active Scanning',
        'tactic': 'Reconnaissance',
        'url': 'https://attack.mitre.org/techniques/T1595/',
        'description': 'Adversaries may execute active reconnaissance scans to gather information that can be used during targeting.',
    },
    'T1190': {
        'name': 'Exploit Public-Facing Application',
        'tactic': 'Initial Access',
        'url': 'https://attack.mitre.org/techniques/T1190/',
        'description': 'Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network.',
    },
    'T1083': {
        'name': 'File and Directory Discovery',
        'tactic': 'Discovery',
        'url': 'https://attack.mitre.org/techniques/T1083/',
        'description': 'Adversaries may enumerate files and directories or search in specific device locations for certain information.',
    },
    'T1548': {
        'name': 'Abuse Elevation Control Mechanism',
        'tactic': 'Privilege Escalation, Defense Evasion',
        'url': 'https://attack.mitre.org/techniques/T1548/',
        'description': 'Adversaries may circumvent mechanisms designed to control elevated privileges.',
    },
    'T1136': {
        'name': 'Create Account',
        'tactic': 'Persistence',
        'url': 'https://attack.mitre.org/techniques/T1136/',
        'description': 'Adversaries may create an account to maintain access to victim systems.',
    },
    'T1046': {
        'name': 'Network Service Discovery',
        'tactic': 'Discovery',
        'url': 'https://attack.mitre.org/techniques/T1046/',
        'description': 'Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices.',
    },
    'T1059': {
        'name': 'Command and Scripting Interpreter',
        'tactic': 'Execution',
        'url': 'https://attack.mitre.org/techniques/T1059/',
        'description': 'Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.',
    },
    'T1005': {
        'name': 'Data from Local System',
        'tactic': 'Collection',
        'url': 'https://attack.mitre.org/techniques/T1005/',
        'description': 'Adversaries may search local system sources to find files of interest and sensitive data prior to Exfiltration.',
    },
    'T1070.001': {
        'name': 'Indicator Removal: Clear Windows Event Logs',
        'tactic': 'Defense Evasion',
        'url': 'https://attack.mitre.org/techniques/T1070/001/',
        'description': 'Adversaries may clear Windows Event Logs to hide the activity of an intrusion.',
    },
    'T1053': {
        'name': 'Scheduled Task/Job',
        'tactic': 'Execution, Persistence, Privilege Escalation',
        'url': 'https://attack.mitre.org/techniques/T1053/',
        'description': 'Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.',
    },
    'T1568': {
        'name': 'Dynamic Resolution',
        'tactic': 'Command and Control',
        'url': 'https://attack.mitre.org/techniques/T1568/',
        'description': 'Adversaries may dynamically establish connections to command and control infrastructure to evade common detections and remediations.',
    },
}


def get_technique(technique_id):
    """Get MITRE ATT&CK technique details by ID."""
    # Handle comma-separated technique IDs
    if ',' in str(technique_id):
        techniques = []
        for tid in technique_id.split(','):
            t = MITRE_TECHNIQUES.get(tid.strip())
            if t:
                techniques.append({**t, 'id': tid.strip()})
        return techniques if techniques else None

    t = MITRE_TECHNIQUES.get(technique_id)
    if t:
        return {**t, 'id': technique_id}
    return None


def get_technique_name(technique_id):
    """Get technique name by ID."""
    if ',' in str(technique_id):
        names = []
        for tid in technique_id.split(','):
            t = MITRE_TECHNIQUES.get(tid.strip())
            if t:
                names.append(t['name'])
        return ', '.join(names) if names else technique_id

    t = MITRE_TECHNIQUES.get(technique_id)
    return t['name'] if t else technique_id


def get_technique_url(technique_id):
    """Get MITRE ATT&CK URL for a technique."""
    t = MITRE_TECHNIQUES.get(technique_id.split(',')[0].strip())
    return t['url'] if t else f'https://attack.mitre.org/techniques/{technique_id}/'


def get_all_techniques():
    """Get all mapped techniques."""
    return {tid: {**t, 'id': tid} for tid, t in MITRE_TECHNIQUES.items()}


def get_tactic_techniques(tactic):
    """Get all techniques for a given tactic."""
    result = {}
    for tid, t in MITRE_TECHNIQUES.items():
        if tactic.lower() in t['tactic'].lower():
            result[tid] = {**t, 'id': tid}
    return result
