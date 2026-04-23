"""
VellumIR — Firewall Log Parser
Supports pfSense, iptables, and Windows Firewall log formats.
Extracts: src_ip, dst_ip, ports, protocol, action.
"""

import re
import os
from core.normalizer import normalize_event

# Reverse shell ports
SUSPICIOUS_PORTS = {4444, 1337, 31337, 9999, 5555, 6666, 8888, 1234}

# iptables/UFW format:
# Jan 15 03:14:22 firewall kernel: [12345.678] iptables-DROP: IN=eth0 ... SRC=192.168.1.5 DST=10.0.0.1 ... PROTO=TCP SPT=54321 DPT=22
# 2026-04-03 08:10:20 ubuntu kernel: [UFW BLOCK] IN=eth0 OUT= SRC=45.33.22.11 DST=10.0.0.50 PROTO=TCP SPT=12345 DPT=22
IPTABLES_RE = re.compile(
    r'(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}))\s+'
    r'(?P<hostname>\S+)\s+'
    r'.*?(?P<action>DROP|ACCEPT|REJECT|BLOCK|DENY|ALLOW).*?'
    r'SRC=(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'DST=(?P<dst_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?'
    r'PROTO=(?P<proto>\w+)'
    r'(?:.*?SPT=(?P<src_port>\d+))?'
    r'(?:.*?DPT=(?P<dst_port>\d+))?'
)

# pfSense CSV-like format:
# rule,sub,anchor,tracker,interface,reason,action,direction,ip_version,...,src_ip,dst_ip,src_port,dst_port,proto
# Or pfSense filterlog format
PFSENSE_RE = re.compile(
    r'(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'filterlog\[\d+\]:\s*'
    r'(?P<fields>.*)'
)

# Windows Firewall format:
# 2026-01-15 03:14:22 DROP TCP 192.168.1.5 10.0.0.1 54321 22 - - - - - - - RECEIVE
WINDOWS_FW_RE = re.compile(
    r'(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<action>DROP|ALLOW)\s+'
    r'(?P<proto>\w+)\s+'
    r'(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'(?P<dst_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'(?P<src_port>\d+)\s+'
    r'(?P<dst_port>\d+)'
)

# Cisco ASA format:
# %ASA-6-302013: Built inbound TCP connection ... for outside:192.168.1.5/54321 ... to inside:10.0.0.1/22
CISCO_ASA_RE = re.compile(
    r'(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'.*?%ASA-(?P<level>\d)-(?P<msg_id>\d+):\s*'
    r'(?P<message>.*)'
)

CISCO_IP_RE = re.compile(
    r'(?:for\s+\w+:|from\s+\w+:)\s*(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(?P<src_port>\d+).*?'
    r'(?:to\s+\w+:)\s*(?P<dst_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/(?P<dst_port>\d+)'
)

# Generic firewall — more flexible pattern for any firewall format
# Matches: timestamp action protocol src_ip dst_ip src_port dst_port
GENERIC_FW_RE = re.compile(
    r'(?P<timestamp>(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+'
    r'.*?'
    r'(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'(?P<dst_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'(?P<src_port>\d+)\s+'
    r'(?P<dst_port>\d+)'
)


def parse_file(file_path, source_file=None):
    """
    Parse a firewall log file (auto-detects format).
    Returns list of normalized events following unified schema.
    """
    events = []
    src_file = source_file or os.path.basename(file_path)

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                raw = line.strip()
                if not raw or raw.startswith('#'):
                    continue

                event = _parse_firewall_line(raw, src_file)
                if event is not None:
                    events.append(normalize_event(event))
    except IOError:
        pass

    return events


def _parse_firewall_line(line, source_file):
    """Try all firewall formats to parse a line."""
    # Try iptables
    event = _try_iptables(line, source_file)
    if event:
        return event

    # Try Windows Firewall
    event = _try_windows_fw(line, source_file)
    if event:
        return event

    # Try pfSense filterlog
    event = _try_pfsense(line, source_file)
    if event:
        return event

    # Try Cisco ASA
    event = _try_cisco_asa(line, source_file)
    if event:
        return event

    # Try generic
    event = _try_generic(line, source_file)
    if event:
        return event

    return None


def _try_iptables(line, source_file):
    """Parse iptables format."""
    m = IPTABLES_RE.search(line)
    if not m:
        return None

    d = m.groupdict()
    dst_port = int(d.get('dst_port', 0) or 0)
    action = d.get('action', '').upper()

    event_type, severity = _classify_firewall_event(action, dst_port, d.get('proto', ''))

    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': d.get('dst_ip'),
        'user': None,
        'hostname': d.get('hostname'),
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'firewall',
    }


def _try_windows_fw(line, source_file):
    """Parse Windows Firewall format."""
    m = WINDOWS_FW_RE.search(line)  # Changed from match() to search()
    if not m:
        return None

    d = m.groupdict()
    dst_port = int(d.get('dst_port', 0) or 0)
    action = d.get('action', '').upper()

    event_type, severity = _classify_firewall_event(action, dst_port, d.get('proto', ''))

    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': d.get('dst_ip'),
        'user': None,
        'hostname': None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'firewall',
    }


def _try_pfsense(line, source_file):
    """Parse pfSense filterlog format."""
    m = PFSENSE_RE.match(line)
    if not m:
        return None

    d = m.groupdict()
    fields = d.get('fields', '').split(',')

    # pfSense filterlog CSV fields vary by version; extract what we can
    src_ip = dst_ip = proto = None
    src_port = dst_port = 0
    action = 'BLOCK'

    # Try to find IPs in the comma-separated fields
    ip_re = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    ips_found = []
    ports_found = []

    for field in fields:
        field = field.strip()
        if ip_re.match(field):
            ips_found.append(field)
        elif field.isdigit() and int(field) < 65536:
            ports_found.append(int(field))
        elif field.upper() in ('PASS', 'BLOCK', 'REJECT'):
            action = field.upper()
            if action == 'PASS':
                action = 'ALLOW'
        elif field.upper() in ('TCP', 'UDP', 'ICMP', 'GRE'):
            proto = field.upper()

    if len(ips_found) >= 2:
        src_ip = ips_found[0]
        dst_ip = ips_found[1]
    elif len(ips_found) == 1:
        src_ip = ips_found[0]

    if len(ports_found) >= 2:
        src_port = ports_found[0]
        dst_port = ports_found[1]
    elif len(ports_found) == 1:
        dst_port = ports_found[0]

    event_type, severity = _classify_firewall_event(action, dst_port, proto or '')

    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'user': None,
        'hostname': d.get('hostname'),
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'firewall',
    }


def _try_cisco_asa(line, source_file):
    """Parse Cisco ASA format."""
    m = CISCO_ASA_RE.match(line)
    if not m:
        return None

    d = m.groupdict()
    message = d.get('message', '')

    # Extract IPs from message
    ip_match = CISCO_IP_RE.search(message)
    src_ip = dst_ip = None
    dst_port = 0

    if ip_match:
        src_ip = ip_match.group('src_ip')
        dst_ip = ip_match.group('dst_ip')
        dst_port = int(ip_match.group('dst_port') or 0)

    action = 'ALLOW' if 'Built' in message or 'Permitted' in message else 'DROP'
    if 'Deny' in message or 'Teardown' in message:
        action = 'DROP'

    event_type, severity = _classify_firewall_event(action, dst_port, '')

    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'user': None,
        'hostname': d.get('hostname'),
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'firewall',
    }


def _try_generic(line, source_file):
    """Try generic firewall pattern - catches most firewall formats."""
    m = GENERIC_FW_RE.search(line)
    if not m:
        return None

    # Check if line contains firewall-related keywords
    upper = line.upper()
    if not any(kw in upper for kw in ['ACCEPT', 'DROP', 'REJECT', 'BLOCK', 'ALLOW', 'DENY', 'PERMIT', 'TCP', 'UDP', 'ICMP']):
        return None

    d = m.groupdict()
    dst_port = int(d.get('dst_port', 0) or 0)

    # Determine action from keywords in line
    action = 'ALLOW'
    for kw in ['DROP', 'REJECT', 'BLOCK', 'DENY']:
        if kw in upper:
            action = 'DROP'
            break
    
    # Determine protocol from keywords
    proto = ''
    for p in ['TCP', 'UDP', 'ICMP', 'GRE']:
        if p in upper:
            proto = p
            break

    event_type, severity = _classify_firewall_event(action, dst_port, proto)

    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': d.get('dst_ip'),
        'user': None,
        'hostname': None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'firewall',
    }


def _classify_firewall_event(action, dst_port, proto):
    """Classify firewall event based on action and port."""
    # Check for reverse shell ports
    if dst_port in SUSPICIOUS_PORTS:
        return 'reverse_shell_port', 'CRITICAL'

    if action in ('DROP', 'REJECT', 'BLOCK', 'DENY'):
        return 'firewall_block', 'LOW'
    elif action in ('ALLOW', 'ACCEPT', 'PASS', 'PERMIT'):
        return 'firewall_allow', 'INFO'
    else:
        return 'firewall_event', 'INFO'


def parse_line(line, source_file=''):
    """Parse a single firewall log line — pure function for testing."""
    event = _parse_firewall_line(line, source_file)
    if event is not None:
        return normalize_event(event)
    return None
