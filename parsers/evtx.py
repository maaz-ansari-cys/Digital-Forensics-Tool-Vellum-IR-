"""
VellumIR — Windows EVTX Parser
Parses Windows Event Log binary format using python-evtx library.
Extracts critical security Event IDs: 4624, 4625, 4648, 4688, 4698, 4720, 4732, 4663, 7045, 1102
"""

import os
import xml.etree.ElementTree as ET
from core.normalizer import normalize_event

try:
    import Evtx.Evtx as evtx
    import Evtx.Views as evtx_views
    EVTX_AVAILABLE = True
except ImportError:
    EVTX_AVAILABLE = False

# Windows Security Event ID mappings
EVENT_ID_MAP = {
    4624: {'event_type': 'successful_login', 'severity': 'INFO', 'desc': 'Successful logon'},
    4625: {'event_type': 'failed_login', 'severity': 'MEDIUM', 'desc': 'Failed logon'},
    4648: {'event_type': 'explicit_credential_login', 'severity': 'MEDIUM', 'desc': 'Logon with explicit credentials'},
    4688: {'event_type': 'process_created', 'severity': 'LOW', 'desc': 'New process created'},
    4698: {'event_type': 'scheduled_task_created', 'severity': 'HIGH', 'desc': 'Scheduled task created'},
    4720: {'event_type': 'user_account_created', 'severity': 'HIGH', 'desc': 'User account created'},
    4732: {'event_type': 'user_added_to_privileged_group', 'severity': 'CRITICAL', 'desc': 'User added to privileged group'},
    4663: {'event_type': 'file_access', 'severity': 'LOW', 'desc': 'Object access attempt'},
    7045: {'event_type': 'service_installed', 'severity': 'MEDIUM', 'desc': 'New service installed'},
    1102: {'event_type': 'audit_log_cleared', 'severity': 'CRITICAL', 'desc': 'Audit log cleared'},
}

# XML namespaces used in EVTX
NS = {
    'e': 'http://schemas.microsoft.com/win/2004/08/events/event',
}


def parse_file(file_path, source_file=None):
    """
    Parse a Windows EVTX file.
    Returns list of normalized events following unified schema.
    """
    if not EVTX_AVAILABLE:
        return _parse_evtx_fallback(file_path, source_file)

    events = []
    src_file = source_file or os.path.basename(file_path)

    try:
        with evtx.Evtx(file_path) as log:
            for record in log.records():
                try:
                    xml_str = record.xml()
                    event = _parse_evtx_record(xml_str, src_file)
                    if event is not None:
                        events.append(normalize_event(event))
                except Exception:
                    continue
    except Exception:
        pass

    return events


def _parse_evtx_record(xml_str, source_file):
    """Parse a single EVTX XML record."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    # Extract System data
    system = root.find('e:System', NS)
    if system is None:
        # Try without namespace
        system = root.find('System')
        if system is None:
            return None

    # Get Event ID
    event_id_elem = system.find('e:EventID', NS)
    if event_id_elem is None:
        event_id_elem = system.find('EventID')
    if event_id_elem is None:
        return None

    try:
        event_id = int(event_id_elem.text)
    except (ValueError, TypeError):
        return None

    # Get timestamp
    time_elem = system.find('e:TimeCreated', NS)
    if time_elem is None:
        time_elem = system.find('TimeCreated')
    timestamp = time_elem.get('SystemTime', '') if time_elem is not None else ''

    # Get computer name
    computer_elem = system.find('e:Computer', NS)
    if computer_elem is None:
        computer_elem = system.find('Computer')
    hostname = computer_elem.text if computer_elem is not None else None

    # Get event data
    event_data = _extract_event_data(root)

    # Map Event ID to our schema
    mapping = EVENT_ID_MAP.get(event_id, {
        'event_type': f'windows_event_{event_id}',
        'severity': 'INFO',
        'desc': f'Windows Event {event_id}'
    })

    # Extract user and IP from event data
    user = _get_user(event_data, event_id)
    src_ip = _get_ip(event_data)

    return {
        'timestamp': timestamp,
        'src_ip': src_ip,
        'dst_ip': None,
        'user': user,
        'hostname': hostname,
        'event_type': mapping['event_type'],
        'severity': mapping['severity'],
        'raw_line': xml_str[:500],  # Truncate for storage
        'source_file': source_file,
        'log_format': 'evtx',
    }


def _extract_event_data(root):
    """Extract EventData key-value pairs from EVTX XML."""
    data = {}

    # Try namespaced EventData
    event_data = root.find('e:EventData', NS)
    if event_data is None:
        event_data = root.find('EventData')

    if event_data is not None:
        for child in event_data:
            name = child.get('Name', '')
            value = child.text or ''
            if name:
                data[name] = value

    # Try UserData as fallback
    user_data = root.find('e:UserData', NS)
    if user_data is None:
        user_data = root.find('UserData')

    if user_data is not None:
        for elem in user_data.iter():
            if elem.text and elem.text.strip():
                tag = elem.tag.split('}')[-1] if '}' in elem.tag else elem.tag
                data[tag] = elem.text.strip()

    return data


def _get_user(event_data, event_id):
    """Extract username from event data based on event type."""
    # Different events store user info in different fields
    user_fields = ['TargetUserName', 'SubjectUserName', 'User', 'AccountName',
                   'MemberName', 'NewTargetUserName']

    for field in user_fields:
        user = event_data.get(field)
        if user and user != '-' and user != 'SYSTEM' and user != 'N/A':
            return user

    return None


def _get_ip(event_data):
    """Extract IP address from event data."""
    ip_fields = ['IpAddress', 'SourceAddress', 'DestAddress', 'ClientAddress',
                 'SourceNetworkAddress', 'WorkstationName']

    for field in ip_fields:
        ip = event_data.get(field)
        if ip and ip != '-' and ip != '::1' and ip != '127.0.0.1':
            return ip

    return None


def _parse_evtx_fallback(file_path, source_file):
    """Fallback parser when python-evtx is not available — handles exported XML."""
    events = []
    src_file = source_file or os.path.basename(file_path)

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()

        # Try to parse as XML export
        if '<Events>' in content or '<Event>' in content:
            # Split by Event tags
            import re
            event_blocks = re.findall(r'<Event[^>]*>.*?</Event>', content, re.DOTALL)
            for block in event_blocks:
                event = _parse_evtx_record(block, src_file)
                if event is not None:
                    events.append(normalize_event(event))
    except Exception:
        pass

    return events


def parse_line(line, source_file=''):
    """Parse a single EVTX XML record — pure function for testing."""
    event = _parse_evtx_record(line, source_file)
    if event is not None:
        return normalize_event(event)
    return None
