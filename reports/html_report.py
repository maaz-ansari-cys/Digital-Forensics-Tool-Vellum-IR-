import os
from jinja2 import Environment, FileSystemLoader
from datetime import datetime, timezone
from core.storage import get_evidence_files

def generate_html_report(case, events, alerts, sessions, iocs, output_path, summary=None, recommendations=None):
    """
    Generate an HTML forensic report using Jinja2 templates.
    """
    template_dir = os.path.join(os.path.dirname(__file__), 'templates')
    env = Environment(loader=FileSystemLoader(template_dir))
    template = env.get_template('report.html')
    
    evidence = get_evidence_files(case['case_id'])
    
    now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    
    html_content = template.render(
        case=case,
        events=events,
        alerts=alerts,
        sessions=sessions,
        iocs=iocs,
        evidence=evidence,
        now=now,
        summary=summary,
        recommendations=recommendations
    )
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    return output_path
