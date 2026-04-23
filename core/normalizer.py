"""
VellumIR — Normalizer
Handles timestamp UTC conversion, unified schema validation, and field normalization.
"""

import re
from datetime import datetime, timezone, timedelta


# Common timestamp formats found in logs
TIMESTAMP_FORMATS = [
    # ISO 8601 variants
    '%Y-%m-%dT%H:%M:%S.%fZ',
    '%Y-%m-%dT%H:%M:%SZ',
    '%Y-%m-%dT%H:%M:%S.%f%z',
    '%Y-%m-%dT%H:%M:%S%z',
    '%Y-%m-%dT%H:%M:%S',
    # Apache/Nginx
    '%d/%b/%Y:%H:%M:%S %z',
    # Syslog
    '%b %d %H:%M:%S',
    # Windows Event additional formats
    '%Y-%m-%d %H:%M:%S',
    '%Y-%m-%d %H:%M:%S.%f',
    '%m/%d/%Y %H:%M:%S',
    # Other common formats
    '%Y%m%dT%H%M%SZ',
    '%d-%b-%Y %H:%M:%S',
    '%a %b %d %H:%M:%S %Y',
]

# Syslog month abbreviations for year inference
SYSLOG_RE = re.compile(r'^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})')


def parse_timestamp(ts_string, assume_year=None):
    """
    Parse a timestamp string into UTC ISO8601 format.
    Handles timezone-aware and timezone-naive timestamps.
    For syslog format without year, assumes current or provided year.
    """
    if not ts_string:
        return datetime.now(timezone.utc).isoformat()

    ts_string = ts_string.strip()

    # Try each known format
    for fmt in TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(ts_string, fmt)

            # Syslog format doesn't have year
            if fmt == '%b %d %H:%M:%S':
                year = assume_year or datetime.now().year
                dt = dt.replace(year=year)

            # Convert to UTC if timezone-aware
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc)
            else:
                # Assume UTC if no timezone info
                dt = dt.replace(tzinfo=timezone.utc)

            return dt.isoformat()
        except (ValueError, OverflowError):
            continue

    # Try epoch timestamps (seconds and milliseconds)
    try:
        ts_num = float(ts_string)
        if ts_num > 1e12:  # Milliseconds
            ts_num = ts_num / 1000
        dt = datetime.fromtimestamp(ts_num, tz=timezone.utc)
        return dt.isoformat()
    except (ValueError, OSError, OverflowError):
        pass

    # Fallback — return as-is with current UTC time marker
    return datetime.now(timezone.utc).isoformat()


def normalize_event(event):
    """
    Normalize a parsed event to the unified schema.
    Ensures all required fields exist and timestamps are UTC ISO8601.
    """
    normalized = {
        'timestamp': parse_timestamp(event.get('timestamp', '')),
        'src_ip': clean_ip(event.get('src_ip')),
        'dst_ip': clean_ip(event.get('dst_ip')),
        'user': clean_string(event.get('user')),
        'hostname': clean_string(event.get('hostname')),
        'event_type': event.get('event_type', 'unknown'),
        'severity': validate_severity(event.get('severity', 'INFO')),
        'raw_line': event.get('raw_line', ''),
        'source_file': event.get('source_file', ''),
        'log_format': event.get('log_format', 'unknown'),
    }
    return normalized


def normalize_events(events):
    """Normalize a list of events."""
    return [normalize_event(e) for e in events]


def clean_ip(ip):
    """Validate and clean an IP address string."""
    if not ip:
        return None
    ip = str(ip).strip()
    # Basic IPv4 validation
    ipv4_re = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
    # Basic IPv6 validation (simplified)
    ipv6_re = re.compile(r'^[0-9a-fA-F:]+$')
    if ipv4_re.match(ip) or ipv6_re.match(ip):
        return ip
    # Try to extract IP from string
    match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', ip)
    if match:
        return match.group(1)
    return ip if ip and ip != '-' else None


def clean_string(s):
    """Clean and validate a string field."""
    if not s:
        return None
    s = str(s).strip()
    return s if s and s != '-' and s != 'N/A' else None


def validate_severity(severity):
    """Validate severity level."""
    valid = {'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'}
    if severity and severity.upper() in valid:
        return severity.upper()
    return 'INFO'


def is_internal_ip(ip):
    """Check if an IP address is internal/private."""
    if not ip:
        return False
    try:
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        first = int(parts[0])
        second = int(parts[1])

        # RFC 1918 ranges
        if first == 10:
            return True
        if first == 172 and 16 <= second <= 31:
            return True
        if first == 192 and second == 168:
            return True
        if first == 127:
            return True
        return False
    except (ValueError, IndexError):
        return False


def is_external_ip(ip):
    """Check if an IP address is external/public."""
    if not ip:
        return False
    return not is_internal_ip(ip)


def calculate_entropy(domain):
    """Calculate Shannon entropy of a domain name for DGA detection."""
    import math
    if not domain:
        return 0.0
    domain = domain.lower().replace('.', '')
    if not domain:
        return 0.0
    freq = {}
    for char in domain:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    length = len(domain)
    for count in freq.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy
