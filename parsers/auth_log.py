"""
VellumIR — Linux Auth Log Parser
Parses /var/log/auth.log and /var/log/secure formats.
Detects: SSH failures/successes, sudo, su, useradd, PAM failures.
"""

import re
import os
from core.normalizer import normalize_event

# Syslog header: Jan 15 03:14:22 webserver sshd[1337]:
SYSLOG_RE = re.compile(
    r'^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?\s*:\s*'
    r'(?P<message>.*)'
)

# SSH failed password
SSH_FAIL_RE = re.compile(
    r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    r'(?: port (?P<port>\d+))?'
)

# SSH accepted password / publickey
SSH_SUCCESS_RE = re.compile(
    r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
    r'(?: port (?P<port>\d+))?'
)

# SSH invalid user
SSH_INVALID_USER_RE = re.compile(
    r'Invalid user (?P<user>\S+) from (?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
)

# sudo command
SUDO_RE = re.compile(
    r'(?P<user>\S+)\s*:\s*.*?COMMAND=(?P<command>.*)'
)

# su command
SU_RE = re.compile(
    r"(?:Successful su|su:.*) for (?P<target_user>\S+) by (?P<user>\S+)|"
    r"session (?:opened|closed) for user (?P<su_user>\S+)"
)

# PAM authentication failure
PAM_FAIL_RE = re.compile(
    r'pam_unix\(.*\):\s*authentication failure.*?user=(?P<user>\S+)'
    r'(?:.*rhost=(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}))?'
)

# useradd / adduser
USERADD_RE = re.compile(
    r'new user: name=(?P<user>\S+)'
)

# groupadd / usermod — adding to group
GROUP_ADD_RE = re.compile(
    r"add '(?P<user>\S+)' to group '(?P<group>\S+)'"
)

# Connection closed / reset
CONN_CLOSE_RE = re.compile(
    r'(?:Connection closed|Disconnected|Connection reset) .*?(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
)


def parse_file(file_path, source_file=None):
    """
    Parse a Linux auth.log or secure log file.
    Returns list of normalized events following unified schema.
    """
    events = []
    src_file = source_file or os.path.basename(file_path)

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                raw = line.strip()
                if not raw:
                    continue

                event = _parse_auth_line(raw, src_file)
                if event is not None:
                    events.append(normalize_event(event))
    except IOError:
        pass

    return events


def _parse_auth_line(line, source_file):
    """Parse a single auth.log line."""
    syslog_match = SYSLOG_RE.match(line)
    if not syslog_match:
        return None

    timestamp = syslog_match.group('timestamp')
    hostname = syslog_match.group('hostname')
    process = syslog_match.group('process')
    message = syslog_match.group('message')

    # Try each pattern in priority order
    event = None

    # SSH failed login
    m = SSH_FAIL_RE.search(message)
    if m:
        event = {
            'event_type': 'ssh_failed_login',
            'severity': 'MEDIUM',
            'user': m.group('user'),
            'src_ip': m.group('src_ip'),
        }

    # SSH successful login
    if event is None:
        m = SSH_SUCCESS_RE.search(message)
        if m:
            event = {
                'event_type': 'ssh_successful_login',
                'severity': 'INFO',
                'user': m.group('user'),
                'src_ip': m.group('src_ip'),
            }

    # SSH invalid user
    if event is None:
        m = SSH_INVALID_USER_RE.search(message)
        if m:
            event = {
                'event_type': 'ssh_invalid_user',
                'severity': 'MEDIUM',
                'user': m.group('user'),
                'src_ip': m.group('src_ip'),
            }

    # sudo command
    if event is None and 'sudo' in process.lower():
        m = SUDO_RE.search(message)
        if m:
            command = m.group('command') or ''
            # Check for privilege escalation
            sev = 'MEDIUM'
            etype = 'sudo_command'
            if 'sudo -i' in message or 'su root' in command or '/bin/bash' in command:
                sev = 'HIGH'
                etype = 'privilege_escalation_sudo'
            event = {
                'event_type': etype,
                'severity': sev,
                'user': m.group('user'),
                'src_ip': None,
            }

    # su command
    if event is None and 'su' in process.lower():
        m = SU_RE.search(message)
        if m:
            user = m.group('user') or m.group('su_user')
            target = m.group('target_user') if m.group('target_user') else None
            sev = 'MEDIUM'
            etype = 'su_session'
            if target == 'root' or 'root' in message:
                sev = 'HIGH'
                etype = 'privilege_escalation_su'
            event = {
                'event_type': etype,
                'severity': sev,
                'user': user,
                'src_ip': None,
            }

    # PAM failure
    if event is None:
        m = PAM_FAIL_RE.search(message)
        if m:
            event = {
                'event_type': 'pam_auth_failure',
                'severity': 'MEDIUM',
                'user': m.group('user'),
                'src_ip': m.group('src_ip') if m.group('src_ip') else None,
            }

    # New user created
    if event is None:
        m = USERADD_RE.search(message)
        if m:
            event = {
                'event_type': 'user_account_created',
                'severity': 'HIGH',
                'user': m.group('user'),
                'src_ip': None,
            }

    # Group modification
    if event is None:
        m = GROUP_ADD_RE.search(message)
        if m:
            group = m.group('group')
            sev = 'MEDIUM'
            etype = 'user_added_to_group'
            if group in ('sudo', 'wheel', 'root', 'admin', 'administrators'):
                sev = 'CRITICAL'
                etype = 'user_added_to_privileged_group'
            event = {
                'event_type': etype,
                'severity': sev,
                'user': m.group('user'),
                'src_ip': None,
            }

    if event is None:
        # Generic auth log event
        event = {
            'event_type': 'auth_log_event',
            'severity': 'INFO',
            'user': None,
            'src_ip': None,
        }

    # Add common fields
    event['timestamp'] = timestamp
    event['dst_ip'] = None
    event['hostname'] = hostname
    event['raw_line'] = line
    event['source_file'] = source_file
    event['log_format'] = 'auth_log'

    return event


def parse_line(line, source_file=''):
    """Parse a single auth.log line — pure function for testing."""
    event = _parse_auth_line(line, source_file)
    if event is not None:
        return normalize_event(event)
    return None
