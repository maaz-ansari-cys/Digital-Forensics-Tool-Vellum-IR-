import os
import uuid
import json
import threading
import time
from datetime import datetime, timezone
from flask import Flask, render_template, request, jsonify, Response, send_from_directory, redirect, url_for, session

from core.storage import (
    init_db, create_case, get_case, list_cases, close_case,
    register_evidence_file, store_events, update_evidence_event_count,
    get_events, get_alerts, get_sessions, get_iocs, get_dashboard_data,
    store_alerts, store_sessions, store_iocs, mark_report_generated,
    get_evidence_files
)
from core.detector import detect_and_parse
from core.rules import run_all_rules
from core.correlator import correlate_events, generate_attack_chain_alerts
from core.time_filter import apply_time_range_filter
from core.extended_metrics import get_extended_metrics, get_timeline_data
from intel.enrichment import enrich_ips_batch
from intel.ioc_matcher import match_iocs, extract_all_ips
from reports.html_report import generate_html_report
from reports.pdf_report import generate_pdf_report
from reports.summary_generator import generate_executive_summary
from reports.recommendations import generate_recommendations

app = Flask(__name__, 
            template_folder='web/templates',
            static_folder='web/static')
app.secret_key = os.urandom(24)

# Global job status for SSE
jobs = {}

@app.before_request
def setup():
    init_db()

# --- Page Routes ---

@app.route('/')
def index():
    cases = list_cases()
    return render_template('index.html', cases=cases)

@app.route('/dashboard/<case_id>')
def dashboard(case_id):
    case = get_case(case_id)
    if not case:
        return redirect(url_for('index'))
    return render_template('dashboard.html', case=case)

@app.route('/query/<case_id>')
def query(case_id):
    case = get_case(case_id)
    if not case:
        return redirect(url_for('index'))
    return render_template('query.html', case=case)

# --- API Endpoints ---

@app.route('/api/case/create', methods=['POST'])
def api_create_case():
    data = request.form
    case_id = str(uuid.uuid4())[:8]
    create_case(
        case_id, 
        data.get('case_name'), 
        data.get('analyst_name'), 
        data.get('description', '')
    )
    return jsonify({'case_id': case_id})

@app.route('/api/logs/upload', methods=['POST'])
def api_upload_logs():
    case_id = request.form.get('case_id')
    if not case_id:
        return jsonify({'error': 'No case_id provided'}), 400
    
    files = request.files.getlist('logs')
    if not files:
        return jsonify({'error': 'No files uploaded'}), 400

    job_id = str(uuid.uuid4())[:8]
    jobs[job_id] = {
        'status': 'starting',
        'progress': 0,
        'message': 'Starting ingestion...',
        'case_id': case_id,
        'files_total': len(files),
        'files_processed': 0,
        'events_found': 0,
        'rules_fired': 0
    }

    # Save files to a temporary directory for processing
    temp_dir = os.path.join('tmp', job_id)
    os.makedirs(temp_dir, exist_ok=True)
    
    saved_files = []
    for f in files:
        if f.filename:  # Ensure filename exists
            path = os.path.join(temp_dir, f.filename)
            try:
                f.save(path)
                saved_files.append((f.filename, path))
                print(f"Saved file: {f.filename} ({os.path.getsize(path)} bytes)")
            except Exception as e:
                print(f"Error saving file {f.filename}: {e}")
                jobs[job_id]['status'] = 'failed'
                jobs[job_id]['message'] = f'Error saving file {f.filename}: {str(e)}'
                return jsonify({'error': f'Failed to save file: {str(e)}'}), 500

    if not saved_files:
        jobs[job_id]['status'] = 'failed'
        jobs[job_id]['message'] = 'No valid files to process'
        return jsonify({'error': 'No valid files to process'}), 400

    # Run processing in a background thread
    thread = threading.Thread(target=process_logs_task, args=(job_id, case_id, saved_files))
    thread.daemon = True
    thread.start()

    return jsonify({'job_id': job_id})

def process_logs_task(job_id, case_id, saved_files):
    job = jobs[job_id]
    all_events = []
    
    try:
        # 1. Parse and store events
        for filename, path in saved_files:
            job['message'] = f'Parsing {filename}...'
            print(f"Processing file: {filename}")
            
            try:
                format_name, events = detect_and_parse(path, source_file=filename)
                print(f"Detected format: {format_name}, found {len(events)} events")
                
                if format_name == 'unknown':
                    job['message'] = f'⚠ Skipping {filename}: Could not detect log format (may be config file, not logs)'
                    print(f"Warning: Unknown format for {filename}")
                    time.sleep(2)  # Give user time to see the message
                    job['files_processed'] += 1
                    job['progress'] = int((job['files_processed'] / job['files_total']) * 40)
                    continue
                
                evidence_id, sha256 = register_evidence_file(case_id, filename, path, log_format=format_name)
                
                if events:
                    store_events(case_id, events)
                    update_evidence_event_count(evidence_id, len(events))
                    all_events.extend(events)
                    job['events_found'] += len(events)
                    print(f"Stored {len(events)} events from {filename}")
                else:
                    job['message'] = f'Warning: No events found in {filename}'
                    print(f"Warning: No events parsed from {filename}")
                    time.sleep(1)
                
            except Exception as e:
                print(f"Error processing {filename}: {e}")
                job['message'] = f'Error processing {filename}: {str(e)}'
                time.sleep(2)  # Give user time to see error
            
            job['files_processed'] += 1
            job['progress'] = int((job['files_processed'] / job['files_total']) * 40)
        
        if not all_events:
            job['status'] = 'completed'
            job['progress'] = 100
            job['message'] = 'Processing complete. No events found in uploaded files.'
            print("No events found in any files")
            return

        # 2. Convert to DataFrame for rules
        import pandas as pd
        df = pd.DataFrame(all_events)
        
        # 3. Enrichment (IP Geoloc)
        job['message'] = 'Enriching IP data...'
        job['progress'] = 50
        ips = extract_all_ips(all_events)
        enrich_ips_batch(ips)
        
        # 4. IOC Matching
        job['message'] = 'Matching IOCs...'
        job['progress'] = 60
        iocs = match_iocs(all_events)
        if iocs:
            store_iocs(case_id, iocs)

        # 5. Detection Rules
        job['message'] = 'Running detection rules...'
        job['progress'] = 70
        alerts = run_all_rules(df)
        if alerts:
            store_alerts(case_id, alerts)
            job['rules_fired'] += len(alerts)

        # 6. Correlation Engine
        job['message'] = 'Correlating events...'
        job['progress'] = 85
        sessions = correlate_events(df)
        if sessions:
            store_sessions(case_id, sessions)
            # Chain alerts
            chain_alerts = generate_attack_chain_alerts(sessions)
            if chain_alerts:
                store_alerts(case_id, chain_alerts)
                job['rules_fired'] += len(chain_alerts)

        job['status'] = 'completed'
        job['progress'] = 100
        job['message'] = f'Processing complete. Found {job["events_found"]} events, {job["rules_fired"]} alerts.'
        print(f"Processing complete: {job['events_found']} events, {job['rules_fired']} alerts")

    except Exception as e:
        job['status'] = 'failed'
        job['message'] = f'Error: {str(e)}'
        print(f"Error in background task: {e}")
        import traceback
        traceback.print_exc()

@app.route('/api/progress/<job_id>')
def api_progress(job_id):
    def generate():
        while True:
            job = jobs.get(job_id)
            if not job:
                yield f"data: {json.dumps({'status': 'not_found'})}\n\n"
                break
            
            yield f"data: {json.dumps(job)}\n\n"
            
            if job['status'] in ('completed', 'failed'):
                break
            time.sleep(1)
            
    return Response(generate(), mimetype='text/event-stream')

@app.route('/api/dashboard/<case_id>')
def api_dashboard_data(case_id):
    # Get time range filter from query params
    time_range = request.args.get('time_range', 'all')
    
    # Apply time filter
    try:
        time_filter = apply_time_range_filter(time_range) if time_range != 'all' else None
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    
    data = get_dashboard_data(case_id)
    alerts = get_alerts(case_id)
    sessions = get_sessions(case_id)
    iocs = get_iocs(case_id)
    
    # Apply time filtering to events if needed
    if time_filter:
        # Filter alerts, sessions based on timestamp
        alerts = [a for a in alerts if _matches_time_filter(a.get('timestamp'), time_filter)]
        sessions = [s for s in sessions if _matches_time_filter(s.get('start_time'), time_filter)]
    
    return jsonify({
        'stats': data,
        'alerts': alerts,
        'sessions': sessions,
        'iocs': iocs
    })


@app.route('/api/dashboard/<case_id>/files')
def api_dashboard_files(case_id):
    """Get uploaded files for this case."""
    try:
        files = get_evidence_files(case_id)
        return jsonify({'files': files})
    except Exception as e:
        return jsonify({'error': f'Failed to retrieve files: {str(e)}'}), 500


@app.route('/api/dashboard/<case_id>/extended')
def api_dashboard_extended(case_id):
    """Get extended dashboard metrics for new visualization cards."""
    time_range = request.args.get('time_range', 'all')
    
    try:
        time_filter = apply_time_range_filter(time_range) if time_range != 'all' else None
        metrics = get_extended_metrics(case_id, time_filter)
        return jsonify(metrics)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': f'Failed to retrieve extended metrics: {str(e)}'}), 500


@app.route('/api/dashboard/<case_id>/timeline')
def api_timeline_data(case_id):
    """Get timeline data with configurable granularity."""
    granularity = request.args.get('granularity', '1h')
    time_range = request.args.get('time_range', 'all')
    
    try:
        time_filter = apply_time_range_filter(time_range) if time_range != 'all' else None
        timeline = get_timeline_data(case_id, granularity, time_filter)
        return jsonify(timeline)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': f'Failed to retrieve timeline data: {str(e)}'}), 500


def _matches_time_filter(timestamp, time_filter):
    """Check if timestamp matches time filter clause."""
    if not timestamp or not time_filter:
        return True
    
    # Simple implementation - for production use SQL filtering
    try:
        if 'datetime' in time_filter:
            # Extract hours from filter
            import re
            match = re.search(r'-(\d+) hours', time_filter)
            if match:
                hours = int(match.group(1))
                from datetime import datetime, timedelta, timezone
                cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
                ts = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                return ts >= cutoff
        elif '>=' in time_filter and '<=' in time_filter:
            # Custom range
            parts = time_filter.split(' AND ')
            start = parts[0].split("'")[1]
            end = parts[1].split("'")[1]
            return start <= timestamp <= end
    except:
        pass
    
    return True

@app.route('/api/query', methods=['POST'])
def api_query():
    data = request.json
    case_id = data.get('case_id')
    filters = data.get('filters', {})
    
    events = get_events(case_id, filters)
    # Re-calculate stats based on filtered data if needed
    # For now just return events
    return jsonify({'events': events})

@app.route('/api/report/generate', methods=['POST'])
def api_generate_report():
    case_id = request.form.get('case_id')
    case = get_case(case_id)
    
    # Data for report
    events = get_events(case_id)
    alerts = get_alerts(case_id)
    sessions = get_sessions(case_id)
    iocs = get_iocs(case_id)
    
    # Generate executive summary and recommendations
    try:
        summary = generate_executive_summary(case, events, alerts, sessions, iocs)
        recommendations = generate_recommendations(alerts, sessions, iocs)
    except Exception as e:
        print(f"Error generating summary/recommendations: {e}")
        summary = None
        recommendations = []
    
    # Create reports directory
    report_dir = os.path.join('reports', 'output', case_id)
    os.makedirs(report_dir, exist_ok=True)
    
    html_path = os.path.join(report_dir, 'report.html')
    pdf_path = os.path.join(report_dir, 'report.pdf')
    
    generate_html_report(case, events, alerts, sessions, iocs, html_path, summary, recommendations)
    generate_pdf_report(case, events, alerts, sessions, iocs, pdf_path, summary, recommendations)
    
    mark_report_generated(case_id)
    
    return jsonify({
        'html_url': f'/api/report/download/{case_id}/html',
        'pdf_url': f'/api/report/download/{case_id}/pdf'
    })

@app.route('/api/report/download/<case_id>/<format>')
def api_download_report(case_id, format):
    report_dir = os.path.join('reports', 'output', case_id)
    filename = 'report.html' if format == 'html' else 'report.pdf'
    
    # Get case name for better filename
    case = get_case(case_id)
    case_name = case.get('case_name', 'Report').replace(' ', '_') if case else 'Report'
    timestamp = datetime.now().strftime('%Y-%m-%d')
    download_name = f"{case_name}_Report_{timestamp}.{format if format == 'pdf' else 'html'}"
    
    return send_from_directory(
        report_dir, 
        filename, 
        as_attachment=True,
        download_name=download_name
    )

@app.route('/api/case/close', methods=['POST'])
def api_close_case():
    case_id = request.form.get('case_id')
    # Auto generate report if not done? 
    # Blueprint says so: "auto-generate report if missing then clear session"
    case = get_case(case_id)
    if case and not case.get('report_generated'):
        # Trigger report generation
        api_generate_report()
    
    close_case(case_id)
    session.clear()
    return jsonify({'status': 'closed'})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
