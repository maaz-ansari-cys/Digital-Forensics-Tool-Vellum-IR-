"""
VellumIR — Cloud JSON Log Parser
Supports AWS CloudTrail, Azure Monitor, and GCP Cloud Logging.
"""

import json
import os
from core.normalizer import normalize_event


def parse_file(file_path, source_file=None):
    """
    Parse cloud platform JSON log files.
    Supports: AWS CloudTrail, Azure Monitor, GCP Cloud Logging.
    Returns list of normalized events following unified schema.
    """
    events = []
    src_file = source_file or os.path.basename(file_path)

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read().strip()

        # Try as JSON array first (CloudTrail wraps in {"Records": [...]})
        try:
            data = json.loads(content)
            if isinstance(data, dict):
                # CloudTrail format: {"Records": [...]}
                records = data.get('Records', data.get('records', [data]))
                if isinstance(records, list):
                    for record in records:
                        event = _parse_cloud_record(record, src_file)
                        if event:
                            events.append(normalize_event(event))
                else:
                    event = _parse_cloud_record(data, src_file)
                    if event:
                        events.append(normalize_event(event))
            elif isinstance(data, list):
                for record in data:
                    if isinstance(record, dict):
                        event = _parse_cloud_record(record, src_file)
                        if event:
                            events.append(normalize_event(event))
            return events
        except json.JSONDecodeError:
            pass

        # Try line-by-line JSON
        for line in content.split('\n'):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    event = _parse_cloud_record(record, src_file)
                    if event:
                        events.append(normalize_event(event))
            except json.JSONDecodeError:
                continue

    except IOError:
        pass

    return events


def _parse_cloud_record(record, source_file):
    """Parse a single cloud JSON record, auto-detecting platform."""
    if not isinstance(record, dict):
        return None

    # Detect platform
    if 'eventVersion' in record or 'eventSource' in record or 'userIdentity' in record:
        return _parse_aws_cloudtrail(record, source_file)
    elif 'operationName' in record and ('category' in record or 'callerIpAddress' in record):
        return _parse_azure(record, source_file)
    elif 'protoPayload' in record or ('logName' in record and 'resource' in record):
        return _parse_gcp(record, source_file)
    else:
        return _parse_generic_cloud(record, source_file)


def _parse_aws_cloudtrail(record, source_file):
    """Parse AWS CloudTrail record."""
    event_name = record.get('eventName', 'unknown')
    event_source = record.get('eventSource', '')
    timestamp = record.get('eventTime', '')
    src_ip = record.get('sourceIPAddress', '')

    # Extract user identity
    user_identity = record.get('userIdentity', {})
    user = (user_identity.get('userName') or
            user_identity.get('arn', '').split('/')[-1] if user_identity.get('arn') else
            user_identity.get('principalId', ''))

    # Classify severity based on event
    event_type, severity = _classify_aws_event(event_name, event_source, record)

    return {
        'timestamp': timestamp,
        'src_ip': src_ip if src_ip and src_ip != 'AWS Internal' else None,
        'dst_ip': None,
        'user': user or None,
        'hostname': event_source,
        'event_type': event_type,
        'severity': severity,
        'raw_line': json.dumps(record)[:500],
        'source_file': source_file,
        'log_format': 'cloud_json',
    }


def _classify_aws_event(event_name, event_source, record):
    """Classify AWS event for severity and type."""
    event_lower = event_name.lower()
    error_code = record.get('errorCode', '')
    response = record.get('response', record.get('responseElements', {}))

    # Defense Evasion - Disabling logging/monitoring
    defense_evasion = ['stoplogging', 'deletetrail', 'updatetrail', 'putbucketpublicaccessblock']
    if event_lower in defense_evasion:
        return f'cloud_{event_name}', 'CRITICAL'

    # Data Destruction
    data_destruction = ['deletebucket', 'deleteobject', 'deletevolume', 'deletesnapshot', 
                       'deletedatabase', 'deletedbinstance']
    if event_lower in data_destruction:
        return f'cloud_{event_name}', 'CRITICAL'

    # IAM privilege escalation indicators
    iam_dangerous = ['attachuserpolicy', 'attachgrouppolicy', 'attachrolepolicy',
                     'putuserpolicy', 'putgrouppolicy', 'putrolepolicy',
                     'createrole', 'createuser', 'addusertogroup',
                     'createaccesskey', 'assumerole']

    if event_lower in iam_dangerous:
        return f'cloud_iam_{event_name}', 'HIGH'

    # ConsoleLogin - Map to standard login event types
    if event_name == 'ConsoleLogin':
        if error_code or (isinstance(response, dict) and response.get('ConsoleLogin') == 'Failure'):
            return 'cloud_login_failure', 'MEDIUM'
        # Check MFA status
        mfa_used = record.get('additionalEventData', {}).get('MFAUsed', 'Yes')
        if mfa_used == 'No':
            return 'cloud_login_success_no_mfa', 'MEDIUM'
        return 'cloud_login_success', 'INFO'

    # GuardDuty Findings
    if 'guardduty' in event_source.lower() or event_name == 'Finding':
        finding_type = record.get('finding_type', record.get('type', ''))
        return f'cloud_guardduty_{finding_type}', 'HIGH'

    # VPC Flow Logs
    if event_name == 'FlowLog':
        action = record.get('action', '')
        if action == 'REJECT':
            return 'cloud_vpc_reject', 'MEDIUM'
        return 'cloud_vpc_accept', 'INFO'

    # CloudWatch Alarms
    if event_name == 'AlarmTriggered':
        return 'cloud_alarm_triggered', 'HIGH'

    # Data access
    if event_name in ('GetObject', 'GetBucketAcl', 'ListBuckets'):
        return f'cloud_data_access_{event_name}', 'LOW'

    # Security group changes - potential exposure
    if 'SecurityGroup' in event_name:
        if 'Authorize' in event_name:
            # Check for dangerous rules (0.0.0.0/0)
            cidr = record.get('cidr', record.get('requestParameters', {}).get('cidrIp', ''))
            if cidr == '0.0.0.0/0':
                return f'cloud_network_{event_name}_public', 'HIGH'
        return f'cloud_network_{event_name}', 'MEDIUM'

    # Instance management
    if any(x in event_name for x in ['Instance', 'Volume', 'Snapshot']):
        return f'cloud_compute_{event_name}', 'LOW'

    # Default
    if error_code:
        return f'cloud_{event_name}_error', 'MEDIUM'
    return f'cloud_{event_name}', 'INFO'


def _parse_azure(record, source_file):
    """Parse Azure Monitor record."""
    operation = record.get('operationName', 'unknown')
    timestamp = record.get('time', record.get('eventTimestamp', ''))
    src_ip = record.get('callerIpAddress', record.get('httpRequest', {}).get('clientIpAddress', ''))

    # Extract user
    caller = record.get('caller', record.get('identity', {}).get('claims', {}).get('name', ''))
    user = caller if isinstance(caller, str) else str(caller)

    category = record.get('category', '')
    result = record.get('resultType', record.get('status', {}).get('value', ''))

    severity = 'INFO'
    if 'write' in operation.lower() or 'delete' in operation.lower():
        severity = 'MEDIUM'
    if 'policy' in operation.lower() or 'role' in operation.lower():
        severity = 'HIGH'
    if result and result.lower() in ('failed', 'failure'):
        severity = 'MEDIUM'

    return {
        'timestamp': timestamp,
        'src_ip': src_ip or None,
        'dst_ip': None,
        'user': user or None,
        'hostname': category,
        'event_type': f'azure_{operation}',
        'severity': severity,
        'raw_line': json.dumps(record)[:500],
        'source_file': source_file,
        'log_format': 'cloud_json',
    }


def _parse_gcp(record, source_file):
    """Parse GCP Cloud Logging record."""
    proto = record.get('protoPayload', {})
    timestamp = record.get('timestamp', record.get('receiveTimestamp', ''))

    method = proto.get('methodName', record.get('operation', {}).get('id', 'unknown'))
    src_ip = proto.get('requestMetadata', {}).get('callerIp', '')
    user = proto.get('authenticationInfo', {}).get('principalEmail', '')

    severity_str = record.get('severity', 'INFO')
    severity_map = {'DEFAULT': 'INFO', 'DEBUG': 'INFO', 'INFO': 'INFO',
                    'NOTICE': 'LOW', 'WARNING': 'MEDIUM', 'ERROR': 'HIGH',
                    'CRITICAL': 'CRITICAL', 'ALERT': 'CRITICAL', 'EMERGENCY': 'CRITICAL'}
    severity = severity_map.get(severity_str.upper(), 'INFO')

    return {
        'timestamp': timestamp,
        'src_ip': src_ip or None,
        'dst_ip': None,
        'user': user or None,
        'hostname': record.get('resource', {}).get('type', ''),
        'event_type': f'gcp_{method}',
        'severity': severity,
        'raw_line': json.dumps(record)[:500],
        'source_file': source_file,
        'log_format': 'cloud_json',
    }


def _parse_generic_cloud(record, source_file):
    """Parse generic cloud JSON record."""
    # Try common field names
    timestamp = (record.get('timestamp') or record.get('time') or
                 record.get('eventTime') or record.get('@timestamp') or
                 record.get('date') or '')
    src_ip = (record.get('sourceIPAddress') or record.get('src_ip') or
              record.get('source_ip') or record.get('client_ip') or 
              record.get('ip') or record.get('remote_addr') or '')
    user = (record.get('user') or record.get('userName') or
            record.get('actor') or record.get('identity') or '')
    event_name = (record.get('eventName') or record.get('event_name') or
                  record.get('action') or record.get('type') or 'cloud_event')
    severity = record.get('severity', record.get('level', 'INFO'))
    
    # Extract cloud provider and service
    cloud_provider = record.get('cloud_provider', '').lower()
    service = record.get('service', '')
    response = record.get('response', '')
    finding_type = record.get('finding_type', '')

    if isinstance(user, dict):
        user = user.get('name', user.get('email', str(user)))
    if isinstance(severity, dict):
        severity = 'INFO'

    # Enhanced event type classification
    event_type = event_name
    
    # Map to standard event types for better detection
    if 'ConsoleLogin' in event_name or 'Login' in event_name:
        if response == 'Failure' or 'fail' in response.lower():
            event_type = 'cloud_login_failure'
            severity = 'MEDIUM'
        elif response == 'Success' or 'success' in response.lower():
            # Check MFA
            mfa_used = record.get('mfa_used', True)
            if not mfa_used or mfa_used == 'false':
                event_type = 'cloud_login_success_no_mfa'
                severity = 'MEDIUM'
            else:
                event_type = 'cloud_login_success'
    
    # GuardDuty findings
    elif 'GuardDuty' in service or 'Finding' in event_name:
        event_type = f'cloud_guardduty_{finding_type}' if finding_type else 'cloud_guardduty_finding'
        severity = 'HIGH'
    
    # VPC Flow Logs
    elif 'FlowLog' in event_name or 'VPC' in service:
        action = record.get('action', '')
        if action == 'REJECT':
            event_type = 'cloud_vpc_reject'
        else:
            event_type = 'cloud_vpc_accept'
    
    # CloudWatch Alarms
    elif 'Alarm' in event_name:
        event_type = 'cloud_alarm_triggered'
        severity = 'HIGH'
    
    # Defense Evasion
    elif any(x in event_name for x in ['StopLogging', 'DeleteTrail', 'DeleteLog', 'DisableLogging']):
        event_type = f'cloud_{event_name}'
        severity = 'CRITICAL'
    
    # Data Destruction
    elif any(x in event_name for x in ['DeleteBucket', 'DeleteObject', 'DeleteVolume', 'DeleteKeyVault', 'DestroyCryptoKey']):
        event_type = f'cloud_{event_name}'
        severity = 'CRITICAL'
    
    # IAM/Privilege Escalation
    elif any(x in event_name for x in ['CreateAccessKey', 'AttachPolicy', 'SetIAMPolicy', 'WriteRoleAssignment', 'CreateServiceAccount']):
        event_type = f'cloud_iam_{event_name}'
        severity = 'HIGH'
    
    # Network Security
    elif 'SecurityGroup' in event_name or 'NetworkSecurityGroup' in event_name:
        cidr = record.get('cidr', '')
        if cidr == '0.0.0.0/0':
            event_type = f'cloud_network_{event_name}_public'
            severity = 'HIGH'
        else:
            event_type = f'cloud_network_{event_name}'
    
    # Otherwise use the event name as-is with cloud_ prefix
    elif not event_type.startswith('cloud_'):
        event_type = f'cloud_{event_name}'

    return {
        'timestamp': str(timestamp),
        'src_ip': str(src_ip) if src_ip else None,
        'dst_ip': None,
        'user': str(user) if user else None,
        'hostname': service or None,
        'event_type': str(event_type),
        'severity': str(severity).upper() if severity else 'INFO',
        'raw_line': json.dumps(record)[:500],
        'source_file': source_file,
        'log_format': 'cloud_json',
    }


def parse_line(line, source_file=''):
    """Parse a single JSON line — pure function for testing."""
    try:
        record = json.loads(line)
        event = _parse_cloud_record(record, source_file)
        if event:
            return normalize_event(event)
    except (json.JSONDecodeError, TypeError):
        pass
    return None
