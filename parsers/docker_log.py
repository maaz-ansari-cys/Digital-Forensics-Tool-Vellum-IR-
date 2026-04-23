"""
VellumIR — Docker Container Log Parser
Parses Docker JSON log format (stdout/stderr from containers).
"""

import json
import os
from core.normalizer import normalize_event


def parse_file(file_path, source_file=None):
    """
    Parse Docker container JSON log file.
    Format: {"log":"message\n","stream":"stdout/stderr","time":"2026-01-15T03:14:22Z"}
    Returns list of normalized events following unified schema.
    """
    events = []
    src_file = source_file or os.path.basename(file_path)

    # Try to extract container ID from filename (e.g., container_abc123.log)
    container_id = _extract_container_id(src_file)

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line_num, line in enumerate(f, 1):
                raw = line.strip()
                if not raw:
                    continue

                try:
                    record = json.loads(raw)
                    event = _parse_docker_record(record, src_file, container_id)
                    if event:
                        events.append(normalize_event(event))
                except json.JSONDecodeError:
                    # Not JSON, treat as plain text log
                    event = _parse_plain_docker_log(raw, src_file, container_id)
                    if event:
                        events.append(normalize_event(event))
    except IOError:
        pass

    return events


def _parse_docker_record(record, source_file, container_id):
    """Parse a single Docker JSON log record."""
    if not isinstance(record, dict):
        return None

    log_msg = record.get('log', '')
    stream = record.get('stream', 'stdout')
    timestamp = record.get('time', record.get('timestamp', ''))

    # Extract container info if present
    if not container_id:
        container_id = record.get('container_id', record.get('container_name', ''))

    # Classify log message
    event_type, severity = _classify_docker_log(log_msg, stream)

    return {
        'timestamp': timestamp,
        'src_ip': None,
        'dst_ip': None,
        'user': None,
        'hostname': container_id or None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': log_msg.strip(),
        'source_file': source_file,
        'log_format': 'docker_log',
    }


def _parse_plain_docker_log(line, source_file, container_id):
    """Parse plain text Docker log line."""
    event_type, severity = _classify_docker_log(line, 'stdout')

    return {
        'timestamp': '',
        'src_ip': None,
        'dst_ip': None,
        'user': None,
        'hostname': container_id or None,
        'event_type': event_type,
        'severity': severity,
        'raw_line': line,
        'source_file': source_file,
        'log_format': 'docker_log',
    }


def _classify_docker_log(message, stream):
    """Classify Docker log message based on content."""
    msg_lower = message.lower()

    # Error patterns
    if stream == 'stderr' or any(kw in msg_lower for kw in ['error', 'exception', 'fatal', 'panic', 'critical']):
        if 'authentication' in msg_lower or 'auth' in msg_lower:
            return 'docker_auth_error', 'HIGH'
        if 'crash' in msg_lower or 'segfault' in msg_lower:
            return 'docker_crash', 'CRITICAL'
        return 'docker_error', 'HIGH'

    # Warning patterns
    if any(kw in msg_lower for kw in ['warn', 'warning', 'deprecated']):
        return 'docker_warning', 'MEDIUM'

    # Authentication events
    if any(kw in msg_lower for kw in ['login', 'logout', 'authentication', 'authorized', 'unauthorized']):
        if any(kw in msg_lower for kw in ['failed', 'denied', 'unauthorized', 'invalid']):
            return 'docker_auth_failure', 'MEDIUM'
        return 'docker_auth_success', 'INFO'

    # Connection events
    if any(kw in msg_lower for kw in ['connection', 'connected', 'disconnected']):
        return 'docker_connection', 'INFO'

    # Default
    return 'docker_log', 'INFO'


def _extract_container_id(filename):
    """Try to extract container ID from filename."""
    import re
    # Match common patterns: container_abc123.log, abc123.log, etc.
    match = re.search(r'([a-f0-9]{12,64})', filename)
    if match:
        return match.group(1)[:12]  # Docker uses 12-char short IDs
    return None


def parse_line(line, source_file=''):
    """Parse a single Docker JSON log line — pure function for testing."""
    try:
        record = json.loads(line)
        event = _parse_docker_record(record, source_file, None)
        if event:
            return normalize_event(event)
    except (json.JSONDecodeError, TypeError):
        event = _parse_plain_docker_log(line, source_file, None)
        if event:
            return normalize_event(event)
    return None
