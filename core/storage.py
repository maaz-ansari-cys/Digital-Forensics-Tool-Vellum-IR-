"""
VellumIR — SQLite Storage Engine
Handles all database CRUD operations, schema creation, evidence hashing.
"""

import sqlite3
import hashlib
import os
import json
from datetime import datetime, timezone


DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'vellumir.db')


def get_db(db_path=None):
    """Get a database connection with WAL mode for performance."""
    path = db_path or DB_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path=None):
    """Initialize all database tables."""
    conn = get_db(db_path)
    cursor = conn.cursor()

    # Cases table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            case_name TEXT NOT NULL,
            analyst_name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            description TEXT,
            status TEXT DEFAULT 'open',
            closed_at TEXT,
            report_generated INTEGER DEFAULT 0
        )
    ''')

    # Evidence files table — tracks ingested log files with SHA-256
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS evidence_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            filename TEXT NOT NULL,
            file_path TEXT,
            file_size INTEGER,
            sha256_hash TEXT NOT NULL,
            log_format TEXT,
            event_count INTEGER DEFAULT 0,
            ingested_at TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        )
    ''')

    # Normalized events table — unified schema
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            src_ip TEXT,
            dst_ip TEXT,
            "user" TEXT,
            hostname TEXT,
            event_type TEXT NOT NULL,
            severity TEXT DEFAULT 'INFO',
            raw_line TEXT,
            source_file TEXT,
            log_format TEXT,
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        )
    ''')

    # Alerts table — detection rule matches
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            mitre_technique TEXT,
            description TEXT,
            source_events TEXT,
            timestamp TEXT NOT NULL,
            src_ip TEXT,
            "user" TEXT,
            kill_chain_stage TEXT,
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        )
    ''')

    # Attack sessions — correlation engine output
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            start_time TEXT NOT NULL,
            end_time TEXT NOT NULL,
            event_count INTEGER,
            stages TEXT,
            overall_severity TEXT,
            events_json TEXT,
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        )
    ''')

    # Geolocation cache — ip-api.com results
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS geo_cache (
            ip TEXT PRIMARY KEY,
            country TEXT,
            city TEXT,
            isp TEXT,
            org TEXT,
            lat REAL,
            lon REAL,
            cached_at TEXT NOT NULL
        )
    ''')

    # IOC table — extracted indicators of compromise
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS iocs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            ioc_type TEXT NOT NULL,
            value TEXT NOT NULL,
            context TEXT,
            source_file TEXT,
            severity TEXT DEFAULT 'INFO',
            FOREIGN KEY (case_id) REFERENCES cases(case_id)
        )
    ''')

    # Create indexes for performance
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_case ON events(case_id)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_case ON alerts(case_id)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_sessions_case ON sessions(case_id)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence_files(case_id)')

    conn.commit()
    conn.close()


# ── Case Operations ──

def create_case(case_id, case_name, analyst_name, description="", db_path=None):
    """Create a new investigation case."""
    conn = get_db(db_path)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        'INSERT INTO cases (case_id, case_name, analyst_name, created_at, description) VALUES (?, ?, ?, ?, ?)',
        (case_id, case_name, analyst_name, now, description)
    )
    conn.commit()
    conn.close()
    return case_id


def get_case(case_id, db_path=None):
    """Retrieve case details."""
    conn = get_db(db_path)
    row = conn.execute('SELECT * FROM cases WHERE case_id = ?', (case_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_cases(db_path=None):
    """List all cases."""
    conn = get_db(db_path)
    rows = conn.execute('SELECT * FROM cases ORDER BY created_at DESC').fetchall()
    conn.close()
    return [dict(r) for r in rows]


def close_case(case_id, db_path=None):
    """Close a case."""
    conn = get_db(db_path)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        'UPDATE cases SET status = ?, closed_at = ? WHERE case_id = ?',
        ('closed', now, case_id)
    )
    conn.commit()
    conn.close()


def mark_report_generated(case_id, db_path=None):
    """Mark that a report has been generated for this case."""
    conn = get_db(db_path)
    conn.execute('UPDATE cases SET report_generated = 1 WHERE case_id = ?', (case_id,))
    conn.commit()
    conn.close()


# ── Evidence File Operations ──

def compute_sha256(file_path):
    """Compute SHA-256 hash of a file for evidence integrity."""
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()


def register_evidence_file(case_id, filename, file_path, log_format=None, db_path=None):
    """Register an ingested log file with its SHA-256 hash."""
    file_size = os.path.getsize(file_path)
    sha256 = compute_sha256(file_path)
    now = datetime.now(timezone.utc).isoformat()

    conn = get_db(db_path)
    # Check if file already ingested (by hash)
    existing = conn.execute(
        'SELECT id FROM evidence_files WHERE case_id = ? AND sha256_hash = ?',
        (case_id, sha256)
    ).fetchone()

    if existing:
        conn.close()
        return None, sha256  # Already ingested

    cursor = conn.execute(
        '''INSERT INTO evidence_files 
           (case_id, filename, file_path, file_size, sha256_hash, log_format, ingested_at) 
           VALUES (?, ?, ?, ?, ?, ?, ?)''',
        (case_id, filename, file_path, file_size, sha256, log_format, now)
    )
    evidence_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return evidence_id, sha256


def update_evidence_event_count(evidence_id, count, db_path=None):
    """Update the event count for an evidence file."""
    conn = get_db(db_path)
    conn.execute(
        'UPDATE evidence_files SET event_count = ? WHERE id = ?',
        (count, evidence_id)
    )
    conn.commit()
    conn.close()


def update_evidence_format(evidence_id, log_format, db_path=None):
    """Update detected format for evidence file."""
    conn = get_db(db_path)
    conn.execute(
        'UPDATE evidence_files SET log_format = ? WHERE id = ?',
        (log_format, evidence_id)
    )
    conn.commit()
    conn.close()


def get_evidence_files(case_id, db_path=None):
    """Get all evidence files for a case."""
    conn = get_db(db_path)
    rows = conn.execute(
        'SELECT * FROM evidence_files WHERE case_id = ? ORDER BY ingested_at',
        (case_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── Event Operations ──

def store_events(case_id, events, db_path=None):
    """Bulk insert normalized events into the database."""
    if not events:
        return 0

    conn = get_db(db_path)
    cursor = conn.cursor()
    count = 0
    for event in events:
        cursor.execute(
            '''INSERT INTO events 
               (case_id, timestamp, src_ip, dst_ip, "user", hostname, event_type, severity, raw_line, source_file, log_format)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (
                case_id,
                event.get('timestamp', ''),
                event.get('src_ip'),
                event.get('dst_ip'),
                event.get('user'),
                event.get('hostname'),
                event.get('event_type', 'unknown'),
                event.get('severity', 'INFO'),
                event.get('raw_line', ''),
                event.get('source_file', ''),
                event.get('log_format', '')
            )
        )
        count += 1

    conn.commit()
    conn.close()
    return count


def get_events(case_id, filters=None, db_path=None):
    """Retrieve events with optional filtering."""
    conn = get_db(db_path)
    query = 'SELECT * FROM events WHERE case_id = ?'
    params = [case_id]

    if filters:
        if filters.get('src_ip'):
            query += ' AND src_ip = ?'
            params.append(filters['src_ip'])
        if filters.get('severity'):
            query += ' AND severity = ?'
            params.append(filters['severity'])
        if filters.get('event_type'):
            query += ' AND event_type = ?'
            params.append(filters['event_type'])
        if filters.get('user'):
            query += ' AND "user" = ?'
            params.append(filters['user'])
        if filters.get('time_start'):
            query += ' AND timestamp >= ?'
            params.append(filters['time_start'])
        if filters.get('time_end'):
            query += ' AND timestamp <= ?'
            params.append(filters['time_end'])
        if filters.get('keyword'):
            query += ' AND raw_line LIKE ?'
            params.append(f"%{filters['keyword']}%")
        if filters.get('log_format'):
            query += ' AND log_format = ?'
            params.append(filters['log_format'])

    query += ' ORDER BY timestamp ASC'

    if filters and filters.get('limit'):
        query += ' LIMIT ?'
        params.append(filters['limit'])

    rows = conn.execute(query, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_event_count(case_id, db_path=None):
    """Get total event count for a case."""
    conn = get_db(db_path)
    row = conn.execute('SELECT COUNT(*) as cnt FROM events WHERE case_id = ?', (case_id,)).fetchone()
    conn.close()
    return row['cnt'] if row else 0


# ── Alert Operations ──

def store_alerts(case_id, alerts, db_path=None):
    """Bulk insert detection alerts."""
    if not alerts:
        return 0

    conn = get_db(db_path)
    count = 0
    for alert in alerts:
        source_events = json.dumps(alert.get('source_events', []))
        conn.execute(
            '''INSERT INTO alerts 
               (case_id, rule_name, severity, mitre_technique, description, source_events, timestamp, src_ip, "user", kill_chain_stage)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (
                case_id,
                alert.get('rule_name', ''),
                alert.get('severity', 'INFO'),
                alert.get('mitre_technique', ''),
                alert.get('description', ''),
                source_events,
                alert.get('timestamp', datetime.now(timezone.utc).isoformat()),
                alert.get('src_ip'),
                alert.get('user'),
                alert.get('kill_chain_stage')
            )
        )
        count += 1

    conn.commit()
    conn.close()
    return count


def get_alerts(case_id, db_path=None):
    """Get all alerts for a case."""
    conn = get_db(db_path)
    rows = conn.execute(
        'SELECT * FROM alerts WHERE case_id = ? ORDER BY timestamp ASC',
        (case_id,)
    ).fetchall()
    conn.close()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d['source_events'] = json.loads(d.get('source_events', '[]'))
        except (json.JSONDecodeError, TypeError):
            d['source_events'] = []
        result.append(d)
    return result


# ── Session Operations ──

def store_sessions(case_id, sessions, db_path=None):
    """Store correlation engine sessions."""
    if not sessions:
        return 0

    conn = get_db(db_path)
    count = 0
    for session in sessions:
        # Clean events to replace NaN with None for valid JSON
        events = session.get('events', [])
        cleaned_events = []
        for event in events:
            cleaned_event = {}
            for key, value in event.items():
                # Replace NaN with None
                if isinstance(value, float):
                    import math
                    if math.isnan(value):
                        cleaned_event[key] = None
                    else:
                        cleaned_event[key] = value
                else:
                    cleaned_event[key] = value
            cleaned_events.append(cleaned_event)
        
        conn.execute(
            '''INSERT INTO sessions 
               (case_id, src_ip, start_time, end_time, event_count, stages, overall_severity, events_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
            (
                case_id,
                session.get('src_ip', ''),
                session.get('start_time', ''),
                session.get('end_time', ''),
                session.get('event_count', 0),
                json.dumps(session.get('stages', [])),
                session.get('overall_severity', 'INFO'),
                json.dumps(cleaned_events)
            )
        )
        count += 1

    conn.commit()
    conn.close()
    return count


def get_sessions(case_id, db_path=None):
    """Get all sessions for a case."""
    conn = get_db(db_path)
    rows = conn.execute(
        'SELECT * FROM sessions WHERE case_id = ? ORDER BY start_time ASC',
        (case_id,)
    ).fetchall()
    conn.close()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d['stages'] = json.loads(d.get('stages', '[]'))
        except (json.JSONDecodeError, TypeError):
            d['stages'] = []
        try:
            d['events'] = json.loads(d.get('events_json', '[]'))
        except (json.JSONDecodeError, TypeError):
            d['events'] = []
        result.append(d)
    return result


# ── IOC Operations ──

def store_iocs(case_id, iocs, db_path=None):
    """Store extracted IOCs."""
    if not iocs:
        return 0

    conn = get_db(db_path)
    count = 0
    for ioc in iocs:
        conn.execute(
            'INSERT INTO iocs (case_id, ioc_type, value, context, source_file, severity) VALUES (?, ?, ?, ?, ?, ?)',
            (
                case_id,
                ioc.get('ioc_type', 'unknown'),
                ioc.get('value', ''),
                ioc.get('context', ''),
                ioc.get('source_file', ''),
                ioc.get('severity', 'INFO')
            )
        )
        count += 1

    conn.commit()
    conn.close()
    return count


def get_iocs(case_id, db_path=None):
    """Get all IOCs for a case."""
    conn = get_db(db_path)
    rows = conn.execute(
        'SELECT * FROM iocs WHERE case_id = ? ORDER BY severity DESC',
        (case_id,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── Geolocation Cache ──

def cache_geo(ip, geo_data, db_path=None):
    """Cache geolocation results."""
    conn = get_db(db_path)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        '''INSERT OR REPLACE INTO geo_cache 
           (ip, country, city, isp, org, lat, lon, cached_at) 
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
        (
            ip,
            geo_data.get('country', ''),
            geo_data.get('city', ''),
            geo_data.get('isp', ''),
            geo_data.get('org', ''),
            geo_data.get('lat'),
            geo_data.get('lon'),
            now
        )
    )
    conn.commit()
    conn.close()


def get_cached_geo(ip, db_path=None):
    """Get cached geolocation for an IP."""
    conn = get_db(db_path)
    row = conn.execute('SELECT * FROM geo_cache WHERE ip = ?', (ip,)).fetchone()
    conn.close()
    return dict(row) if row else None


def get_all_cached_geo(db_path=None):
    """Get all cached geolocation data."""
    conn = get_db(db_path)
    rows = conn.execute('SELECT * FROM geo_cache').fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── Dashboard Aggregation Queries ──

def get_dashboard_data(case_id, db_path=None):
    """Get all data needed for dashboard rendering."""
    conn = get_db(db_path)

    # Event volume timeline (events per hour)
    timeline = conn.execute('''
        SELECT strftime('%Y-%m-%d %H:00', replace(replace(timestamp, 'T', ' '), '+00:00', '')) as hour, COUNT(*) as count
        FROM events WHERE case_id = ?
        GROUP BY hour ORDER BY hour
    ''', (case_id,)).fetchall()

    # Top source IPs
    top_ips = conn.execute('''
        SELECT src_ip, COUNT(*) as count
        FROM events WHERE case_id = ? AND src_ip IS NOT NULL AND src_ip != ''
        GROUP BY src_ip ORDER BY count DESC LIMIT 20
    ''', (case_id,)).fetchall()

    # Severity breakdown
    severity = conn.execute('''
        SELECT severity, COUNT(*) as count
        FROM events WHERE case_id = ?
        GROUP BY severity
    ''', (case_id,)).fetchall()

    # Log source distribution
    sources = conn.execute('''
        SELECT log_format, COUNT(*) as count
        FROM events WHERE case_id = ?
        GROUP BY log_format
    ''', (case_id,)).fetchall()

    # Total counts
    total_events = conn.execute(
        'SELECT COUNT(*) as cnt FROM events WHERE case_id = ?', (case_id,)
    ).fetchone()

    total_alerts = conn.execute(
        'SELECT COUNT(*) as cnt FROM alerts WHERE case_id = ?', (case_id,)
    ).fetchone()

    conn.close()

    return {
        'timeline': [dict(r) for r in timeline],
        'top_ips': [dict(r) for r in top_ips],
        'severity': [dict(r) for r in severity],
        'sources': [dict(r) for r in sources],
        'total_events': total_events['cnt'] if total_events else 0,
        'total_alerts': total_alerts['cnt'] if total_alerts else 0
    }


def clear_case_data(case_id, db_path=None):
    """Clear all analysis data for a case (events, alerts, sessions, iocs) but keep case record."""
    conn = get_db(db_path)
    conn.execute('DELETE FROM events WHERE case_id = ?', (case_id,))
    conn.execute('DELETE FROM alerts WHERE case_id = ?', (case_id,))
    conn.execute('DELETE FROM sessions WHERE case_id = ?', (case_id,))
    conn.execute('DELETE FROM iocs WHERE case_id = ?', (case_id,))
    conn.commit()
    conn.close()
