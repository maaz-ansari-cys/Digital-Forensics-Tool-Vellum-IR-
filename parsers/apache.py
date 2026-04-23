"""
VellumIR — Apache/Nginx Access Log Parser
Parses Combined Log Format and JSON format into the unified schema.
"""

import re
import os
import json
from core.normalizer import normalize_event

# Apache/Nginx Combined Log Format:
# 192.168.1.5 - - [15/Jan/2026:03:14:22 +0000] "GET /admin/config.php HTTP/1.1" 404 512 "-" "sqlmap/1.7"
COMBINED_LOG_RE = re.compile(
    r'^(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'  # IP
    r'(?P<ident>\S+)\s+'                                       # Ident
    r'(?P<user>\S+)\s+'                                        # User
    r'\[(?P<timestamp>[^\]]+)\]\s+'                            # Timestamp
    r'"(?P<method>[A-Z]+)\s+(?P<url>\S+)\s*(?P<protocol>[^"]*)"\s+'  # Request
    r'(?P<status>\d{3})\s+'                                    # Status code
    r'(?P<bytes>\S+)'                                          # Bytes
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'  # Referer + UA
)

# Error log format
ERROR_LOG_RE = re.compile(
    r'^\[(?P<timestamp>[^\]]+)\]\s+\[(?P<level>\w+)\]\s+'
    r'(?:\[pid\s+\d+[^\]]*\]\s+)?'
    r'(?:\[client\s+(?P<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?\]\s+)?'
    r'(?P<message>.*)'
)

# Malicious user agents
MALICIOUS_UA = ['sqlmap', 'nikto', 'masscan', 'nmap', 'havij', 'dirbuster',
                'gobuster', 'wfuzz', 'hydra', 'medusa', 'burpsuite']

# Sensitive endpoints
SENSITIVE_ENDPOINTS = ['/admin', '/.env', '/config', '/.git', '/wp-admin',
                       '/phpmyadmin', '/wp-login', '/.htaccess', '/.htpasswd',
                       '/backup', '/wp-config', '/server-status', '/server-info']

# SQL injection patterns
SQLI_PATTERNS = [
    r'(?i)UNION\s+SELECT', r'(?i)OR\s+1\s*=\s*1', r'(?i)DROP\s+TABLE',
    r'(?i)SELECT\s+.*\s+FROM', r"(?i)'\s*OR\s*'", r'(?i)--\s*',
    r'(?i);\s*DROP', r'(?i)CONCAT\s*\(', r'(?i)CHAR\s*\(',
    r'(?i)BENCHMARK\s*\(', r'(?i)SLEEP\s*\(', r'(?i)LOAD_FILE\s*\('
]


def parse_file(file_path, source_file=None):
    """
    Parse an Apache/Nginx access log file (text or JSON format).
    Returns list of normalized events following unified schema.
    """
    events = []
    src_file = source_file or os.path.basename(file_path)

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()
            
            # Try to parse as JSON array first (Kibana exports)
            if content.strip().startswith('['):
                try:
                    json_data = json.loads(content)
                    if isinstance(json_data, list):
                        for item in json_data:
                            event = _parse_json_log(item, src_file)
                            if event:
                                events.append(normalize_event(event))
                        return events
                except json.JSONDecodeError:
                    pass
            
            # Parse line by line
            for line_num, line in enumerate(content.splitlines(), 1):
                raw = line.strip()
                if not raw:
                    continue

                # Try JSON format first
                event = _parse_json_log_line(raw, src_file)
                if event is None:
                    # Try text format
                    event = _parse_access_line(raw, src_file)
                if event is None:
                    event = _parse_error_line(raw, src_file)
                if event is not None:
                    events.append(normalize_event(event))
    except IOError:
        pass

    return events


def _parse_json_log_line(line, source_file):
    """Parse a single JSON log line."""
    try:
        data = json.loads(line)
        return _parse_json_log(data, source_file)
    except (json.JSONDecodeError, TypeError):
        return None


def _parse_json_log(data, source_file):
    """Parse a JSON log object (from Kibana, Logstash, etc.)."""
    if not isinstance(data, dict):
        return None
    
    # Extract common fields with various naming conventions
    src_ip = (data.get('remote_addr') or data.get('clientip') or 
              data.get('client_ip') or data.get('source_ip') or 
              data.get('src_ip') or data.get('ip'))
    
    status = (data.get('status') or data.get('status_code') or 
              data.get('statusCode') or data.get('response'))
    
    url = (data.get('request') or data.get('path') or 
           data.get('url') or data.get('uri'))
    
    user_agent = (data.get('user_agent') or data.get('userAgent') or 
                  data.get('agent') or data.get('http_user_agent'))
    
    method = (data.get('method') or data.get('verb') or 
              data.get('http_method'))
    
    user = (data.get('user') or data.get('remote_user') or 
            data.get('username'))
    
    timestamp = (data.get('timestamp') or data.get('@timestamp') or 
                 data.get('time') or data.get('datetime'))
    
    # Try to extract from nested structures
    if not url and 'request' in data and isinstance(data['request'], dict):
        url = data['request'].get('path') or data['request'].get('url')
        method = data['request'].get('method')
    
    # Convert status to int
    try:
        status = int(status) if status else 0
    except (ValueError, TypeError):
        status = 0
    
    # Classify the request
    event_type, severity = _classify_request(
        status, 
        url or '', 
        user_agent or '', 
        method or ''
    )
    
    # Handle user field
    if user == '-' or not user:
        user = None
    
    return {
        'timestamp': timestamp or '',
        'src_ip': src_ip,
        'dst_ip': None,
        'user': user,
        'hostname': None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': json.dumps(data),
        'source_file': source_file,
        'log_format': 'apache',
    }


def _parse_access_line(line, source_file):
    """Parse a single Combined Log Format line."""
    match = COMBINED_LOG_RE.match(line)
    if not match:
        return None

    d = match.groupdict()
    status = int(d.get('status', 0))
    url = d.get('url', '')
    user_agent = d.get('user_agent', '')
    method = d.get('method', '')

    # Determine event type and severity
    event_type, severity = _classify_request(status, url, user_agent, method)

    user = d.get('user', '-')
    if user == '-':
        user = None

    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': None,
        'user': user,
        'hostname': None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'apache',
    }


def _parse_error_line(line, source_file):
    """Parse an Apache/Nginx error log line."""
    match = ERROR_LOG_RE.match(line)
    if not match:
        return None

    d = match.groupdict()
    level = d.get('level', 'error').lower()

    severity_map = {'emerg': 'CRITICAL', 'alert': 'CRITICAL', 'crit': 'CRITICAL',
                    'error': 'HIGH', 'warn': 'MEDIUM', 'notice': 'LOW', 'info': 'INFO'}
    severity = severity_map.get(level, 'INFO')

    return {
        'timestamp': d.get('timestamp', ''),
        'src_ip': d.get('src_ip'),
        'dst_ip': None,
        'user': None,
        'hostname': None,
        'event_type': f'http_error_{level}',
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'apache',
    }


def _classify_request(status, url, user_agent, method):
    """Classify an HTTP request and assign event type + severity."""
    url_lower = url.lower() if url else ''
    ua_lower = user_agent.lower() if user_agent else ''

    # SQL injection detection
    for pattern in SQLI_PATTERNS:
        if re.search(pattern, url):
            return 'sqli_attempt', 'HIGH'

    # Malicious user agent
    for ua in MALICIOUS_UA:
        if ua in ua_lower:
            return 'malicious_user_agent', 'HIGH'

    # Sensitive endpoint access
    for endpoint in SENSITIVE_ENDPOINTS:
        if url_lower.startswith(endpoint) or endpoint in url_lower:
            return 'sensitive_endpoint_access', 'MEDIUM'

    # Status code classification
    if status == 200:
        return 'http_200_ok', 'INFO'
    elif status == 301 or status == 302:
        return 'http_redirect', 'INFO'
    elif status == 401:
        return 'http_401_unauthorized', 'MEDIUM'
    elif status == 403:
        return 'http_403_forbidden', 'MEDIUM'
    elif status == 404:
        return 'http_404_not_found', 'LOW'
    elif status >= 500:
        return 'http_500_error', 'HIGH'
    else:
        return f'http_{status}', 'INFO'


def parse_line(line, source_file=''):
    """Parse a single log line — pure function for testing."""
    event = _parse_access_line(line, source_file)
    if event is None:
        event = _parse_error_line(line, source_file)
    if event is not None:
        return normalize_event(event)
    return None
