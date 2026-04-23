from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image
from datetime import datetime, timezone
import os
from core.storage import get_evidence_files

def generate_pdf_report(case, events, alerts, sessions, iocs, output_path, summary=None, recommendations=None):
    """
    Generate a forensic-grade PDF report using ReportLab.
    Includes cover page, case metadata, evidence inventory, alerts, 
    attack chain, and IOC list.
    """
    doc = SimpleDocTemplate(output_path, pagesize=A4, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=18)
    styles = getSampleStyleSheet()
    
    # Custom Styles
    title_style = ParagraphStyle('ReportTitle', parent=styles['Heading1'], fontSize=24, alignment=1, spaceAfter=20, textColor=colors.HexColor('#0056b3'))
    heading_style = ParagraphStyle('SectionHeading', parent=styles['Heading2'], fontSize=16, spaceBefore=20, spaceAfter=10, borderPadding=5, backColor=colors.HexColor('#f0f4f8'), leftIndent=0)
    normal_style = styles['Normal']
    mono_style = ParagraphStyle('Mono', parent=styles['Normal'], fontName='Courier', fontSize=8)
    
    story = []
    
    # --- Cover Page ---
    story.append(Spacer(1, 2*inch))
    story.append(Paragraph("VELLUM IR", title_style))
    story.append(Paragraph("Digital Forensics & Incident Response", ParagraphStyle('SubTitle', parent=styles['Normal'], fontSize=14, alignment=1, spaceAfter=40)))
    story.append(Spacer(1, 1*inch))
    
    # Metadata Table
    meta_data = [
        ["Investigation Asset", ""],
        ["Case Name:", case['case_name']],
        ["Case ID:", case['case_id']],
        ["Analyst:", case['analyst_name']],
        ["Date:", datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')],
        ["Status:", case['status'].upper()]
    ]
    
    meta_table = Table(meta_data, colWidths=[2*inch, 3*inch])
    meta_table.setStyle(TableStyle([
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('SPAN', (0,0), (1,0)),
        ('ALIGN', (0,0), (1,0), 'CENTER'),
        ('LINEBELOW', (0,0), (1,0), 1, colors.black),
        ('GRID', (0,1), (-1,-1), 0.5, colors.grey),
        ('BACKGROUND', (0,0), (1,0), colors.HexColor('#0056b3')),
        ('TEXTCOLOR', (0,0), (1,0), colors.white),
        ('PADDING', (0,0), (-1,-1), 8)
    ]))
    
    story.append(meta_table)
    story.append(PageBreak())
    
    # --- Section 1: Executive Summary ---
    story.append(Paragraph("1. Executive Summary", heading_style))
    
    if summary and summary.get('summary_text'):
        story.append(Paragraph(summary['summary_text'], normal_style))
    else:
        story.append(Paragraph(case.get('description') or "No summary provided by analyst.", normal_style))
    
    story.append(Spacer(1, 0.2*inch))
    
    # Simple Stats Table
    stats_data = [
        ["Total Events", "Alerts Fired", "Sessions", "Critical IOCs"],
        [str(len(events)), str(len(alerts)), str(len(sessions)), str(len(iocs))]
    ]
    stats_table = Table(stats_data, colWidths=[1.25*inch]*4)
    stats_table.setStyle(TableStyle([
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f0f4f8')),
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,1), (-1,1), 14),
    ]))
    story.append(stats_table)
    
    # --- Section 2: Evidence Inventory ---
    story.append(Paragraph("2. Evidence Inventory & Integrity", heading_style))
    evidence = get_evidence_files(case['case_id'])
    
    ev_data = [["Filename", "Format", "Size", "SHA-256 Hash"]]
    for f in evidence[:10]:  # Limit to 10 files
        ev_data.append([
            Paragraph(f['filename'], ParagraphStyle('FileName', parent=normal_style, fontSize=8)),
            f['log_format'], 
            f"{f['file_size']} B", 
            Paragraph(f['sha256_hash'][:32] + "...", mono_style)
        ])
    
    ev_table = Table(ev_data, colWidths=[1.5*inch, 1*inch, 0.75*inch, 2.25*inch])
    ev_table.setStyle(TableStyle([
        ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE', (0,0), (-1,0), 9),
        ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f0f4f8')),
        ('VALIGN', (0,0), (-1,-1), 'TOP'),
    ]))
    story.append(ev_table)
    if len(evidence) > 10:
        story.append(Paragraph(f"<i>Showing 10 most recent files. Total evidence files: {len(evidence)}</i>", 
                              ParagraphStyle('Note', parent=normal_style, fontSize=9, textColor=colors.grey)))
    
    # --- Section 3: Priority Alerts ---
    story.append(Paragraph("3. Detected Incidents (Alerts)", heading_style))
    if alerts:
        al_data = [["Timestamp", "Severity", "Rule Name", "MITRE", "Description"]]
        for a in alerts[:10]: # Limit to 10 most critical
            severity_color = colors.green
            if a['severity'] == 'CRITICAL': severity_color = colors.red
            elif a['severity'] == 'HIGH': severity_color = colors.orange
            elif a['severity'] == 'MEDIUM': severity_color = colors.gold
            
            al_data.append([
                a['timestamp'][11:19],
                Paragraph(a['severity'], ParagraphStyle('Sev', parent=normal_style, textColor=severity_color, fontName='Helvetica-Bold', fontSize=8)),
                Paragraph(a['rule_name'], ParagraphStyle('RuleName', parent=normal_style, fontSize=8)),
                a.get('mitre_technique', '-'),
                Paragraph(a.get('description', '')[:80], ParagraphStyle('Desc', parent=normal_style, fontSize=7))
            ])
        
        al_table = Table(al_data, colWidths=[0.8*inch, 0.8*inch, 1.2*inch, 0.8*inch, 2*inch])
        al_table.setStyle(TableStyle([
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 9),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f0f4f8')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        story.append(al_table)
        if len(alerts) > 10:
            story.append(Paragraph(f"<i>Showing 10 most critical alerts. Total alerts: {len(alerts)}</i>", 
                                  ParagraphStyle('Note', parent=normal_style, fontSize=9, textColor=colors.grey)))
    else:
        story.append(Paragraph("No alerts detected in dataset.", normal_style))
        
    # --- Section 4: Attack Chain Correlation ---
    story.append(Paragraph("4. Attack Chain Reconstruction", heading_style))
    if sessions:
        for s in sessions[:10]:
            chain_text = f"<b>Attacker: {s['src_ip']}</b> | Severity: {s['overall_severity']}<br/>"
            chain_text += f"<font size=8>Timeline: {s['start_time']} to {s['end_time']}</font><br/>"
            chain_text += f"Stages: {' -> '.join(s['stages'])}"
            story.append(Paragraph(chain_text, normal_style))
            story.append(Spacer(1, 0.1*inch))
    else:
        story.append(Paragraph("No multi-stage attack sessions correlated.", normal_style))

    # --- Section 5: IOC List ---
    story.append(Paragraph("5. Indicators of Compromise (IOCs)", heading_style))
    if iocs:
        ioc_data = [["Type", "Value", "Context", "Severity"]]
        for i in iocs[:10]:  # Limit to 10 most critical
            sev_color = colors.green
            if i['severity'] == 'CRITICAL': sev_color = colors.red
            elif i['severity'] == 'HIGH': sev_color = colors.orange
            
            ioc_data.append([
                i['ioc_type'], 
                Paragraph(i['value'], mono_style), 
                Paragraph(i.get('context', '')[:50], ParagraphStyle('Context', parent=normal_style, fontSize=8)),
                Paragraph(i['severity'], ParagraphStyle('IocSev', parent=normal_style, 
                         textColor=sev_color, fontName='Helvetica-Bold', fontSize=8))
            ])
        
        ioc_table = Table(ioc_data, colWidths=[1*inch, 2*inch, 1.8*inch, 0.8*inch])
        ioc_table.setStyle(TableStyle([
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 9),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f0f4f8')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        story.append(ioc_table)
        if len(iocs) > 10:
            story.append(Paragraph(f"<i>Showing 10 most critical IOCs. Total IOCs: {len(iocs)}</i>", 
                                  ParagraphStyle('Note', parent=normal_style, fontSize=9, textColor=colors.grey)))
    else:
        story.append(Paragraph("No critical IOCs identified.", normal_style))
    
    # --- Section 6: Recommendations ---
    story.append(Paragraph("6. Remediation Recommendations", heading_style))
    if recommendations:
        story.append(Paragraph("<b>⚠ Important:</b> Review all recommendations carefully before implementation. Automated actions are flagged but require manual approval.", 
                              ParagraphStyle('Warning', parent=normal_style, fontSize=9, 
                                           backColor=colors.HexColor('#fff3cd'), borderPadding=8)))
        story.append(Spacer(1, 0.1*inch))
        
        rec_data = [["Priority", "Category", "Action", "Auto"]]
        for rec in recommendations[:10]:  # Limit to 10 highest priority
            priority_color = colors.green
            if rec['priority'] == 'CRITICAL': priority_color = colors.red
            elif rec['priority'] == 'HIGH': priority_color = colors.orange
            elif rec['priority'] == 'MEDIUM': priority_color = colors.gold
            
            rec_data.append([
                Paragraph(rec['priority'], ParagraphStyle('RecPri', parent=normal_style, 
                         textColor=priority_color, fontName='Helvetica-Bold', fontSize=8)),
                Paragraph(rec['category'], ParagraphStyle('RecCat', parent=normal_style, fontSize=8)),
                Paragraph(rec['action'][:100], ParagraphStyle('RecAction', parent=normal_style, fontSize=8)),
                '✓' if rec.get('automated') else '✗'
            ])
        
        rec_table = Table(rec_data, colWidths=[0.8*inch, 1*inch, 3.2*inch, 0.5*inch])
        rec_table.setStyle(TableStyle([
            ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
            ('FONTSIZE', (0,0), (-1,0), 9),
            ('GRID', (0,0), (-1,-1), 0.5, colors.grey),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f0f4f8')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        story.append(rec_table)
        if len(recommendations) > 10:
            story.append(Paragraph(f"<i>Showing 10 highest priority recommendations. Total recommendations: {len(recommendations)}</i>", 
                                  ParagraphStyle('Note', parent=normal_style, fontSize=9, textColor=colors.grey)))
    else:
        story.append(Paragraph("No specific recommendations generated.", normal_style))
    
    # --- Footer ---
    story.append(Spacer(1, 0.5*inch))
    story.append(Paragraph("<b>VellumIR by Maaz Ansari</b>", 
                          ParagraphStyle('Footer1', parent=normal_style, alignment=1, fontSize=10)))
    story.append(Paragraph("VellumIR - Forensic Intelligence Platform", 
                          ParagraphStyle('Footer2', parent=normal_style, alignment=1, fontSize=9, textColor=colors.grey)))
    story.append(Paragraph("© 2026 CYC303 Digital Forensics Project. This report is for investigative purposes only.", 
                          ParagraphStyle('Footer3', parent=normal_style, alignment=1, fontSize=8, textColor=colors.grey)))
        
    # Build PDF
    doc.build(story)
    return output_path
