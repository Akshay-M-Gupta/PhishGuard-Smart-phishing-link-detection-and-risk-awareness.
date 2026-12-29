"""PDF and CSV security report generation for PhishGuard."""
import csv
import io
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def build_scan_pdf(report: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title=f"PhishGuard Report - {report['domain']}")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("PhishGuard — URL Security Analysis Report", styles["Title"]),
        Spacer(1, 6),
        Paragraph(
            "Research-Based Functional MVP (Developer: Akshay Gupta). "
            "Automated scans cannot certify a website as completely safe.",
            styles["BodyText"],
        ),
        Spacer(1, 12),
    ]
    rows = [
        ["Analyzed URL (non-clickable)", report["normalized_url"]],
        ["Overall Security Verdict", report["verdict"]],
        ["ML Phishing Probability", f"{report['ml_probability']}% ({report['ml_model']})"],
        ["Connection Security", report["connection_security"]["protocol"]],
        ["SSL/TLS Certificate Status", f"{report['ssl_status']['label']} — {report['ssl_status']['details']}"],
        ["Domain Reputation / RDAP", report["domain_reputation"]["rdap"]["summary"]],
        ["Threat Intelligence", report["threat_intel"]["summary"]],
    ]
    t = Table(rows, colWidths=[165, 335])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(t)
    story.append(Spacer(1, 12))
    story.append(Paragraph("Detected Indicators", styles["Heading2"]))
    if report["indicators"]:
        for ind in report["indicators"]:
            story.append(Paragraph(f"- {ind}", styles["BodyText"]))
    else:
        story.append(Paragraph("No suspicious lexical or TLS indicators triggered.", styles["BodyText"]))
    if report["uncompleted_checks"]:
        story.append(Spacer(1, 8))
        story.append(Paragraph("Checks That Could Not Be Completed", styles["Heading2"]))
        for chk in report["uncompleted_checks"]:
            story.append(Paragraph(f"- {chk}", styles["BodyText"]))
    doc.build(story)
    return buf.getvalue()


def build_history_csv(records) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp", "URL", "Domain", "Scheme", "ML Probability (%)", "Connection", "SSL Status", "Verdict"])
    for r in records:
        writer.writerow([
            r.id, r.created_at.isoformat(), r.normalized_url, r.domain, r.scheme,
            r.ml_probability, r.connection_status, r.ssl_status, r.verdict,
        ])
    return buf.getvalue().encode("utf-8")
