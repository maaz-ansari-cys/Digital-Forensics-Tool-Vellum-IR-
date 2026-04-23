"""
VellumIR — Extended Dashboard Metrics
Provides additional analytics for new dashboard visualization cards.
"""

import sqlite3
from collections import Counter


def get_extended_metrics(case_id, time_range_filter=None, db_path='vellumir.db'):
    """
    Get extended dashboard metrics for new visualization cards.
    
    Args:
        case_id: Case identifier
        time_range_filter: Optional SQL WHERE clause for time filtering
        db_path: Path to SQLite database
    
    Returns:
        dict with keys: top_users, top_hostnames, geo_heatmap, 
                       mitre_techniques, login_ratio, top_commands
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Build WHERE clause
    where_clause = f"case_id = ?"
    params = [case_id]
    
    if time_range_filter:
        where_clause += f" AND {time_range_filter}"
    
    # 1. Top Targeted Users
    query = f"""
        SELECT user, COUNT(*) as count
        FROM events
        WHERE {where_clause} AND user IS NOT NULL AND user != ''
        GROUP BY user
        ORDER BY count DESC
        LIMIT 10
    """
    cursor.execute(query, params)
    top_users = [{'user': row['user'], 'count': row['count']} for row in cursor.fetchall()]
    
    # 2. Top Attacked Systems
    query = f"""
        SELECT hostname, COUNT(*) as count
        FROM events
        WHERE {where_clause} AND hostname IS NOT NULL AND hostname != ''
        GROUP BY hostname
        ORDER BY count DESC
        LIMIT 10
    """
    cursor.execute(query, params)
    top_hostnames = [{'hostname': row['hostname'], 'count': row['count']} for row in cursor.fetchall()]
    
    # 3. Geographic Heatmap Data
    query = f"""
        SELECT g.country, g.lat, g.lon, COUNT(*) as count
        FROM events e
        JOIN geo_cache g ON e.src_ip = g.ip
        WHERE {where_clause} AND g.lat IS NOT NULL AND g.lon IS NOT NULL
        GROUP BY g.country, g.lat, g.lon
        ORDER BY count DESC
    """
    cursor.execute(query, params)
    geo_heatmap = [{'country': row['country'], 'lat': row['lat'], 
                    'lon': row['lon'], 'count': row['count']} for row in cursor.fetchall()]
    
    # 4. MITRE ATT&CK Technique Distribution
    query = f"""
        SELECT mitre_technique, COUNT(*) as count
        FROM alerts
        WHERE case_id = ? AND mitre_technique IS NOT NULL AND mitre_technique != '-'
        GROUP BY mitre_technique
        ORDER BY count DESC
    """
    cursor.execute(query, [case_id])
    mitre_techniques = [{'technique': row['mitre_technique'], 'count': row['count']} 
                        for row in cursor.fetchall()]
    
    # 5. Failed vs Successful Login Ratio
    # Enhanced to support Docker, Cloud, SSH, and other login types
    query = f"""
        SELECT 
            SUM(CASE WHEN 
                event_type LIKE '%failed%login%' OR 
                event_type LIKE '%invalid%user%' OR
                event_type LIKE '%auth_failure%' OR
                event_type LIKE '%auth_error%' OR
                event_type LIKE '%login_failure%' OR
                event_type = 'docker_auth_failure' OR
                event_type = 'cloud_login_failure'
                THEN 1 ELSE 0 END) as failed,
            SUM(CASE WHEN 
                event_type LIKE '%successful%login%' OR 
                event_type LIKE '%accepted%' OR
                event_type LIKE '%auth_success%' OR
                event_type LIKE '%login_success%' OR
                event_type = 'docker_auth_success' OR
                event_type = 'cloud_login_success' OR
                event_type = 'cloud_login_success_no_mfa'
                THEN 1 ELSE 0 END) as successful
        FROM events
        WHERE {where_clause}
    """
    cursor.execute(query, params)
    row = cursor.fetchone()
    failed = row['failed'] or 0
    successful = row['successful'] or 0
    ratio = (successful / failed * 100) if failed > 0 else 0
    
    login_ratio = {
        'failed': failed,
        'successful': successful,
        'ratio': round(ratio, 2)
    }
    
    # 6. Top Commands Executed (Enhanced for Docker, Cloud, and traditional logs)
    query = f"""
        SELECT raw_line, event_type, COUNT(*) as count
        FROM events
        WHERE {where_clause} 
        AND (
            event_type LIKE '%sudo%' OR 
            event_type LIKE '%powershell%' OR 
            event_type = 'process_created' OR
            event_type LIKE 'docker_%' OR
            event_type LIKE 'cloud_%' OR
            log_format = 'docker_log' OR
            log_format = 'cloud_json'
        )
        AND raw_line IS NOT NULL
        GROUP BY raw_line
        ORDER BY count DESC
        LIMIT 10
    """
    cursor.execute(query, params)
    top_commands = []
    for row in cursor.fetchall():
        # Extract command from raw line
        command = _extract_command(row['raw_line'], row['event_type'])
        if command:
            top_commands.append({'command': command, 'count': row['count']})
    
    conn.close()
    
    return {
        'top_users': top_users,
        'top_hostnames': top_hostnames,
        'geo_heatmap': geo_heatmap,
        'mitre_techniques': mitre_techniques,
        'login_ratio': login_ratio,
        'top_commands': top_commands
    }


def _extract_command(raw_line, event_type=''):
    """Extract command from raw log line - supports multiple log formats."""
    if not raw_line:
        return None
    
    import re
    import json
    
    # For Docker JSON logs
    if 'docker' in event_type.lower() or '"log":' in raw_line:
        try:
            data = json.loads(raw_line)
            if 'log' in data:
                log_msg = data['log'].strip()
                # Extract meaningful parts from Docker log messages
                if len(log_msg) > 10:
                    return log_msg[:100]
        except:
            pass
    
    # For Cloud JSON logs
    if 'cloud' in event_type.lower() or '"eventName"' in raw_line or '"event_name"' in raw_line:
        try:
            data = json.loads(raw_line)
            # Extract event name and user
            event_name = data.get('eventName', data.get('event_name', ''))
            user = data.get('user', data.get('userName', ''))
            service = data.get('service', data.get('eventSource', ''))
            if event_name:
                return f"{service}: {event_name} by {user}"[:100]
        except:
            pass
    
    # For sudo logs
    if 'COMMAND=' in raw_line:
        parts = raw_line.split('COMMAND=')
        if len(parts) > 1:
            return parts[1].strip()[:100]
    
    # For PowerShell logs
    if 'CommandLine' in raw_line or 'ScriptBlock' in raw_line:
        # Extract from XML or JSON
        match = re.search(r'(?:CommandLine|ScriptBlock)[>=:]\s*([^<\n]+)', raw_line)
        if match:
            return match.group(1).strip()[:100]
    
    # For process creation
    if 'process_created' in raw_line.lower():
        # Try to extract process name
        match = re.search(r'(?:NewProcessName|ProcessName)[>=:]\s*([^<\n]+)', raw_line)
        if match:
            return match.group(1).strip()[:100]
    
    return raw_line[:100]


def get_timeline_data(case_id, granularity='1h', time_range_filter=None, db_path='vellumir.db'):
    """
    Get event timeline with configurable granularity.
    
    Args:
        case_id: Case identifier
        granularity: One of '15m', '30m', '1h', '6h', '12h'
        time_range_filter: Optional SQL WHERE clause
        db_path: Path to SQLite database
    
    Returns:
        list: [{bucket: str, count: int}] sorted chronologically
    """
    if granularity not in ['15m', '30m', '1h', '6h', '12h']:
        raise ValueError(f"Invalid granularity: {granularity}")
    
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    # Map granularity to SQLite strftime format
    # Normalize ISO timestamps (replace T with space, strip timezone offset) for strftime compatibility
    format_map = {
        '15m': "strftime('%Y-%m-%d %H:', replace(replace(timestamp, 'T', ' '), '+00:00', '')) || printf('%02d', CAST(strftime('%M', replace(replace(timestamp, 'T', ' '), '+00:00', '')) AS INTEGER) / 15 * 15)",
        '30m': "strftime('%Y-%m-%d %H:', replace(replace(timestamp, 'T', ' '), '+00:00', '')) || printf('%02d', CAST(strftime('%M', replace(replace(timestamp, 'T', ' '), '+00:00', '')) AS INTEGER) / 30 * 30)",
        '1h':  "strftime('%Y-%m-%d %H:00', replace(replace(timestamp, 'T', ' '), '+00:00', ''))",
        '6h':  "strftime('%Y-%m-%d ', replace(replace(timestamp, 'T', ' '), '+00:00', '')) || printf('%02d:00', CAST(strftime('%H', replace(replace(timestamp, 'T', ' '), '+00:00', '')) AS INTEGER) / 6 * 6)",
        '12h': "strftime('%Y-%m-%d ', replace(replace(timestamp, 'T', ' '), '+00:00', '')) || printf('%02d:00', CAST(strftime('%H', replace(replace(timestamp, 'T', ' '), '+00:00', '')) AS INTEGER) / 12 * 12)"
    }
    
    bucket_expr = format_map[granularity]
    
    # Build query
    where_clause = "case_id = ?"
    params = [case_id]
    
    if time_range_filter:
        where_clause += f" AND {time_range_filter}"
    
    query = f"""
        SELECT {bucket_expr} as bucket, COUNT(*) as count
        FROM events
        WHERE {where_clause}
        GROUP BY bucket
        ORDER BY bucket
        LIMIT 1000
    """
    
    cursor.execute(query, params)
    timeline = [{'bucket': row['bucket'], 'count': row['count']} for row in cursor.fetchall()]
    
    conn.close()
    return timeline
