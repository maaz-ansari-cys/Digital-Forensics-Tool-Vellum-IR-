"""
VellumIR — Format Auto-Detector
Reads first 10 lines of a file and determines which parser to use.
"""

import os
import re
import json


# Apache Combined Log Format regex
APACHE_RE = re.compile(
    r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s.*\[.+\]\s"[A-Z]+\s'
)

# Linux auth.log indicators
AUTH_LOG_KEYWORDS = ['sshd', 'sudo', 'PAM', 'useradd', 'passwd', 'groupadd', 'su:', 'su[']

# Firewall log indicators
FIREWALL_KEYWORDS = ['ACCEPT', 'DROP', 'REJECT', 'BLOCK', 'ALLOW', 'DENY']
FIREWALL_RE = re.compile(
    r'(?:SRC|src)=\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|'
    r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+\s*->\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+'
)

# DNS log indicators
DNS_KEYWORDS = ['query', 'NOERROR', 'NXDOMAIN', 'REFUSED', 'SERVFAIL']
DNS_QUERY_TYPES = [' A ', ' AAAA ', ' MX ', ' NS ', ' PTR ', ' CNAME ', ' SOA ', ' TXT ', ' SRV ']


def detect_format(file_path):
    """
    Auto-detect log format by examining file extension and first 10 lines.
    
    Returns: tuple (format_name, confidence)
        format_name: 'evtx', 'apache', 'auth_log', 'firewall', 'cloud_json', 'docker_log', 'dns_log', 'unknown'
        confidence: float 0.0-1.0
    """
    if not os.path.exists(file_path):
        return 'unknown', 0.0

    filename = os.path.basename(file_path).lower()
    ext = os.path.splitext(filename)[1].lower()

    # EVTX files — binary format, detect by extension
    if ext == '.evtx':
        return 'evtx', 1.0

    # JSON files — read full content for reliable array detection
    if ext == '.json':
        json_format = _check_json_format_file(file_path)
        if json_format:
            if _is_kibana_dashboard(_read_sample_lines(file_path, 10)):
                print(f"Warning: {filename} appears to be a Kibana dashboard config, not log data")
                return 'unknown', 0.0
            return json_format

    # Try to read first 10 non-empty lines
    lines = _read_sample_lines(file_path, 10)

    if not lines:
        return 'unknown', 0.0

    # Check if JSON format (cloud or docker)
    json_format = _check_json_format(lines)
    if json_format:
        # Check if it's a Kibana dashboard config (not actual logs)
        if _is_kibana_dashboard(lines):
            print(f"Warning: {filename} appears to be a Kibana dashboard config, not log data")
            return 'unknown', 0.0
        return json_format

    # Check Apache/Nginx Combined Log Format
    if _check_apache(lines):
        return 'apache', 0.9

    # Check auth.log / secure
    if _check_auth_log(lines, filename):
        return 'auth_log', 0.9

    # Check firewall logs
    if _check_firewall(lines):
        return 'firewall', 0.85

    # Check DNS logs
    if _check_dns(lines):
        return 'dns_log', 0.8

    return 'unknown', 0.0


def _is_kibana_dashboard(lines):
    """Check if JSON is a Kibana dashboard config rather than log data."""
    try:
        combined = '\n'.join(lines)
        if combined.strip().startswith('['):
            data = json.loads(combined)
            if isinstance(data, list) and len(data) > 0:
                first = data[0]
                # Kibana dashboard indicators
                if isinstance(first, dict):
                    if '_type' in first and first['_type'] in ('dashboard', 'visualization', 'search'):
                        return True
                    if 'kibanaSavedObjectMeta' in str(first):
                        return True
                    if 'panelsJSON' in str(first) or 'visState' in str(first):
                        return True
    except:
        pass
    return False


def _read_sample_lines(file_path, count=10):
    """Read first N non-empty lines from a file."""
    lines = []
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                stripped = line.strip()
                if stripped:
                    lines.append(stripped)
                    if len(lines) >= count:
                        break
    except (IOError, UnicodeDecodeError):
        try:
            with open(file_path, 'r', encoding='latin-1') as f:
                for line in f:
                    stripped = line.strip()
                    if stripped:
                        lines.append(stripped)
                        if len(lines) >= count:
                            break
        except IOError:
            return []
    return lines


def _check_json_format_file(file_path):
    """Read full file content and detect JSON format — handles pretty-printed arrays."""
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()
        data = json.loads(content)
    except (IOError, json.JSONDecodeError):
        return None

    items = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        # Could be a single record or a wrapper like {"Records": [...]}
        for key in ('Records', 'records', 'events', 'logs', 'hits'):
            if key in data and isinstance(data[key], list):
                items = data[key]
                break
        if not items:
            items = [data]

    if not items:
        return None

    apache_indicators = 0
    cloud_indicators = 0
    docker_indicators = 0
    dns_indicators = 0

    for item in items[:5]:
        if not isinstance(item, dict):
            continue
        
        # Check cloud indicators FIRST (higher priority)
        # Cloud logs have specific fields that are strong indicators
        if any(k in item for k in ['cloud_provider', 'eventName', 'eventSource', 'userIdentity', 'operationName', 'protoPayload', 'event_name']):
            cloud_indicators += 2  # Strong indicator
        
        # Docker indicators
        if 'log' in item and 'stream' in item and 'time' in item:
            docker_indicators += 2
        elif 'container_id' in item or 'container_name' in item:
            docker_indicators += 1
        
        # DNS JSON indicators
        if any(k in item for k in ['query', 'qtype', 'qtype_name']) and any(k in item for k in ['client', 'src_ip', 'answers', 'rcode', 'rcode_name']):
            dns_indicators += 2
        
        # Apache indicators (check last, as they're more generic)
        # Only count as Apache if it has HTTP-specific fields AND no cloud indicators
        if any(k in item for k in ['request', 'status', 'method', 'path', 'url']) and 'cloud_provider' not in item:
            apache_indicators += 1
        # user_agent alone is not enough (cloud logs can have it too)
        if any(k in item for k in ['remote_addr', 'clientip', 'client_ip']) and 'cloud_provider' not in item:
            apache_indicators += 1

    # Prioritize detection: DNS > Cloud > Docker > Apache
    if dns_indicators > 0:
        return 'dns_log', 0.95
    elif cloud_indicators > 0:
        return 'cloud_json', 0.95
    elif docker_indicators > 0:
        return 'docker_log', 0.9
    elif apache_indicators > 0:
        return 'apache', 0.9
    else:
        return 'cloud_json', 0.7  # Default JSON to cloud


def _check_json_format(lines):
    """Check if lines are JSON and determine if cloud, docker, or apache."""
    json_count = 0
    docker_indicators = 0
    cloud_indicators = 0
    apache_indicators = 0

    for line in lines:
        try:
            data = json.loads(line)
            json_count += 1

            # Apache/Nginx JSON log indicators (common in Kibana exports)
            if any(k in data for k in ['request', 'status', 'method', 'path', 'url']):
                apache_indicators += 1
            if 'user_agent' in data or 'userAgent' in data or 'agent' in data:
                apache_indicators += 1
            if 'response' in data or 'status_code' in data or 'statusCode' in data:
                apache_indicators += 1
            if 'remote_addr' in data or 'clientip' in data or 'client_ip' in data:
                apache_indicators += 1

            # Docker log indicators
            if 'log' in data and 'stream' in data and 'time' in data:
                docker_indicators += 1
            elif 'container_id' in data or 'container_name' in data:
                docker_indicators += 1

            # AWS CloudTrail indicators
            if 'eventVersion' in data or 'eventName' in data or 'eventSource' in data:
                cloud_indicators += 1
            elif 'userIdentity' in data or 'sourceIPAddress' in data:
                cloud_indicators += 1

            # Azure indicators
            if 'operationName' in data and ('category' in data or 'callerIpAddress' in data):
                cloud_indicators += 1

            # GCP indicators
            if 'protoPayload' in data or ('logName' in data and 'resource' in data):
                cloud_indicators += 1

            # Generic cloud JSON — has timestamp and identity fields
            if any(k in data for k in ['eventTime', 'timestamp', 'time']) and \
               any(k in data for k in ['userIdentity', 'identity', 'actor', 'principalId']):
                cloud_indicators += 1

        except (json.JSONDecodeError, TypeError):
            continue

    # Also check if entire content is a JSON array
    if json_count == 0 and lines:
        try:
            combined = '\n'.join(lines)
            if combined.strip().startswith('['):
                data = json.loads(combined)
                if isinstance(data, list) and len(data) > 0:
                    json_count = len(data)
                    # Check first few items for indicators
                    sample_size = min(3, len(data))
                    for i in range(sample_size):
                        if isinstance(data[i], dict):
                            item = data[i]
                            # Apache indicators
                            if any(k in item for k in ['request', 'status', 'method', 'user_agent']):
                                apache_indicators += 1
                            # Cloud indicators
                            if any(k in item for k in ['eventName', 'eventSource', 'userIdentity', 'operationName']):
                                cloud_indicators += 1
        except (json.JSONDecodeError, TypeError):
            pass

    if json_count == 0:
        return None

    # Prioritize Apache if it has strong indicators
    if apache_indicators >= json_count * 0.5:
        return 'apache', 0.9
    elif docker_indicators > cloud_indicators and docker_indicators > apache_indicators:
        return 'docker_log', 0.9
    elif cloud_indicators > 0:
        return 'cloud_json', 0.9
    elif json_count >= len(lines) * 0.5:
        return 'cloud_json', 0.7  # Default JSON to cloud

    return None


def _check_apache(lines):
    """Check if lines match Apache/Nginx Combined Log Format."""
    matches = sum(1 for line in lines if APACHE_RE.match(line))
    return matches >= len(lines) * 0.5


def _check_auth_log(lines, filename=''):
    """Check if lines match Linux auth.log format."""
    # Filename hints
    if any(name in filename for name in ['auth.log', 'auth_log', 'secure', 'syslog']):
        return True

    keyword_matches = 0
    for line in lines:
        for keyword in AUTH_LOG_KEYWORDS:
            if keyword in line:
                keyword_matches += 1
                break
    return keyword_matches >= len(lines) * 0.3


def _check_firewall(lines):
    """Check if lines match firewall log format."""
    matches = 0
    for line in lines:
        upper_line = line.upper()
        has_keyword = any(kw in upper_line for kw in FIREWALL_KEYWORDS)
        has_ip_pattern = bool(FIREWALL_RE.search(line))
        if has_keyword and has_ip_pattern:
            matches += 1
        elif has_keyword and (':' in line or 'port' in line.lower()):
            matches += 1
    return matches >= len(lines) * 0.3


def _check_dns(lines):
    """Check if lines match DNS query log format."""
    matches = 0
    for line in lines:
        has_dns_keyword = any(kw.lower() in line.lower() for kw in DNS_KEYWORDS)
        has_query_type = any(qt in line for qt in DNS_QUERY_TYPES)
        if has_dns_keyword and has_query_type:
            matches += 1
        elif has_dns_keyword and ('query' in line.lower() or 'response' in line.lower()):
            matches += 1
    return matches >= len(lines) * 0.3


def get_parser(format_name):
    """
    Return the parser module for a given format name.
    Each parser module has a parse_file(filepath) function that returns list of events.
    """
    parsers = {
        'apache': 'parsers.apache',
        'evtx': 'parsers.evtx',
        'auth_log': 'parsers.auth_log',
        'firewall': 'parsers.firewall',
        'cloud_json': 'parsers.cloud_json',
        'docker_log': 'parsers.docker_log',
        'dns_log': 'parsers.dns_log',
    }

    module_name = parsers.get(format_name)
    if not module_name:
        return None

    import importlib
    try:
        module = importlib.import_module(module_name)
        return module
    except ImportError:
        return None


def detect_and_parse(file_path, source_file=None):
    """
    Auto-detect file format and parse it.
    Returns: (format_name, events_list)
    """
    format_name, confidence = detect_format(file_path)

    if format_name == 'unknown':
        return 'unknown', []

    parser = get_parser(format_name)
    if parser is None:
        return format_name, []

    src = source_file or os.path.basename(file_path)
    events = parser.parse_file(file_path, source_file=src)
    return format_name, events
