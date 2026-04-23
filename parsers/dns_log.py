"""
VellumIR — DNS Query Log Parser
Supports Pi-hole, BIND, and Windows DNS Server formats.
Includes Shannon entropy calculation for DGA domain detection.
"""

import re
import os
import math
from core.normalizer import normalize_event

# Pi-hole format: timestamp dnsmasq[PID]: query[A] domain.com from 192.168.1.5
PIHOLE_RE = re.compile(
    r'(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'dnsmasq\[\d+\]:\s*'
    r'(?P<action>query|forwarded|reply|cached|config)\[(?P<qtype>\w+)\]\s+'
    r'(?P<domain>\S+)\s+'
    r'(?:from|to|is)\s+'
    r'(?P<ip>\S+)'
)

# BIND query log: client @0x... 192.168.1.5#54321 (domain.com): query: domain.com IN A
BIND_RE = re.compile(
    r'(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}|'
    r'\d{2}-\w{3}-\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+|'
    r'[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'.*?client\s+(?:@\S+\s+)?(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})#\d+\s+'
    r'\((?P<domain>[^)]+)\):\s*'
    r'(?:query|view\s+\w+):\s*\S+\s+IN\s+(?P<qtype>\w+)'
)

# Windows DNS Server: timestamp ThreadID Context InternalPacketIdentifier UDP/TCP Send/Recv IP ... qtype domain
WINDOWS_DNS_RE = re.compile(
    r'(?P<timestamp>\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s*(?:AM|PM)?|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'.*?(?:Snd|Rcv|PACKET)\s+'
    r'(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'.*?(?P<qtype>A|AAAA|MX|NS|PTR|CNAME|SOA|TXT|SRV)\s+'
    r'(?P<domain>\S+)'
)

# Generic DNS log pattern
GENERIC_DNS_RE = re.compile(
    r'(?P<timestamp>\S+\s+\S+(?:\s+\S+)?)\s+'
    r'.*?(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}).*?'
    r'(?:query|request|lookup)\s*(?:\[(?P<qtype>\w+)\])?\s*'
    r'(?P<domain>[a-zA-Z0-9][-a-zA-Z0-9.]+\.[a-zA-Z]{2,})'
)

# Known malicious TLDs
SUSPICIOUS_TLDS = {'.tk', '.ml', '.ga', '.cf', '.gq', '.top', '.xyz', '.buzz',
                   '.club', '.work', '.date', '.stream', '.download', '.racing'}


def parse_file(file_path, source_file=None):
    """Parse a DNS query log file. Returns list of normalized events."""
    events = []
    src_file = source_file or os.path.basename(file_path)

    try:
        # Check if file is JSON format
        if file_path.lower().endswith('.json'):
            return _parse_json_file(file_path, src_file)
        
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                raw = line.strip()
                if not raw or raw.startswith('#'):
                    continue
                event = _parse_dns_line(raw, src_file)
                if event is not None:
                    events.append(normalize_event(event))
    except IOError:
        pass
    return events


def _parse_json_file(file_path, source_file):
    """Parse DNS logs in JSON format."""
    import json
    from datetime import datetime
    
    events = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read().strip()
        
        data = json.loads(content)
        if not isinstance(data, list):
            # If it's a dict, try to find an array inside
            for key in ('records', 'queries', 'logs', 'events'):
                if key in data and isinstance(data[key], list):
                    data = data[key]
                    break
            if not isinstance(data, list):
                data = [data]
        
        for record in data:
            if not isinstance(record, dict):
                continue
            
            # Extract fields from JSON record
            query = record.get('query', record.get('domain', ''))
            if not query:
                continue
            
            # Timestamp handling
            ts = record.get('ts', record.get('timestamp', record.get('time', '')))
            if isinstance(ts, (int, float)):
                # Unix timestamp
                timestamp = datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
            else:
                timestamp = str(ts)
            
            # Client/source IP
            client = record.get('client', record.get('src_ip', record.get('source_ip', '')))
            
            # Query type
            qtype = record.get('qtype_name', record.get('qtype', record.get('type', 'A')))
            
            # Response code
            rcode = record.get('rcode_name', record.get('rcode', 'NOERROR'))
            
            # Answers
            answers = record.get('answers', record.get('response', []))
            
            # Calculate entropy for DGA detection
            entropy = calculate_entropy(query)
            
            # Classify the DNS query
            event_type, severity = _classify_dns(query, entropy, rcode)
            
            event = {
                'timestamp': timestamp,
                'src_ip': client if client else None,
                'dst_ip': None,
                'user': None,
                'hostname': None,
                'event_type': event_type,
                'severity': severity,
                'raw_line': json.dumps(record)[:500],
                'source_file': source_file,
                'log_format': 'dns_log',
            }
            events.append(normalize_event(event))
    
    except (IOError, json.JSONDecodeError) as e:
        print(f"Error parsing DNS JSON file: {e}")
        pass
    
    return events


def _parse_dns_line(line, source_file):
    """Parse a single DNS log line."""
    event = _try_pihole(line, source_file)
    if event:
        return event
    event = _try_bind(line, source_file)
    if event:
        return event
    event = _try_windows_dns(line, source_file)
    if event:
        return event
    event = _try_generic_dns(line, source_file)
    return event


def _try_pihole(line, source_file):
    m = PIHOLE_RE.search(line)
    if not m:
        return None
    d = m.groupdict()
    domain = d.get('domain', '')
    entropy = calculate_entropy(domain)
    event_type, severity = _classify_dns(domain, entropy, d.get('action', 'query'))
    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('ip'),
        'dst_ip': None,
        'user': None,
        'hostname': d.get('hostname'),
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'dns_log',
    }


def _try_bind(line, source_file):
    m = BIND_RE.search(line)
    if not m:
        return None
    d = m.groupdict()
    domain = d.get('domain', '')
    entropy = calculate_entropy(domain)
    event_type, severity = _classify_dns(domain, entropy, 'query')
    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': None,
        'user': None,
        'hostname': None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'dns_log',
    }


def _try_windows_dns(line, source_file):
    m = WINDOWS_DNS_RE.search(line)
    if not m:
        return None
    d = m.groupdict()
    domain = d.get('domain', '').rstrip('.')
    entropy = calculate_entropy(domain)
    event_type, severity = _classify_dns(domain, entropy, 'query')
    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': None,
        'user': None,
        'hostname': None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'dns_log',
    }


def _try_generic_dns(line, source_file):
    m = GENERIC_DNS_RE.search(line)
    if not m:
        return None
    d = m.groupdict()
    domain = d.get('domain', '')
    entropy = calculate_entropy(domain)
    event_type, severity = _classify_dns(domain, entropy, 'query')
    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': None,
        'user': None,
        'hostname': None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'dns_log',
    }


def calculate_entropy(domain):
    """Calculate Shannon entropy of a domain name (without TLD dots)."""
    if not domain:
        return 0.0
    # Remove TLD and dots for entropy calculation
    parts = domain.lower().split('.')
    name = ''.join(parts[:-1]) if len(parts) > 1 else parts[0]
    if not name:
        return 0.0
    freq = {}
    for char in name:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    length = len(name)
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def _classify_dns(domain, entropy, action):
    """Classify DNS event for DGA or suspicious TLD."""
    domain_lower = domain.lower()
    name_part = domain_lower.split('.')[0] if '.' in domain_lower else domain_lower

    # DGA detection: high entropy + long name (adjusted thresholds)
    if entropy >= 3.5 and len(name_part) >= 12:
        return 'dga_domain', 'MEDIUM'

    # Suspicious TLD check
    for tld in SUSPICIOUS_TLDS:
        if domain_lower.endswith(tld):
            return 'suspicious_tld_query', 'LOW'

    if action == 'blocked' or action == 'config':
        return 'dns_blocked', 'LOW'

    return 'dns_query', 'INFO'


def parse_line(line, source_file=''):
    """Parse a single DNS log line — pure function for testing."""
    event = _parse_dns_line(line, source_file)
    if event is not None:
        return normalize_event(event)
    return None
