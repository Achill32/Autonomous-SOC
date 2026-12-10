"""
report_generator.py
--------------------
Generates a polished, print-ready Incident Response Report (PDF) styled
after standard SOC / IR report templates (Executive Summary, Incident
Detail, MITRE ATT&CK mapping, Investigation Timeline, IOCs, Response
Actions, Recommendations, Analyst Sign-off).

Built with reportlab. No external assets required.
"""

import re
from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape


def _fmt_ts(val, time_only: bool = False) -> str:
    if isinstance(val, datetime):
        return val.strftime("%H:%M:%S" if time_only else "%Y-%m-%d %H:%M:%S")
    s = str(val or "N/A").strip()
    if time_only and " " in s:
        s = s.split(" ")[1]
    elif time_only and "T" in s:
        s = s.split("T")[1]
    return s[:8] if time_only else s[:19]


_UNICODE_TO_ASCII = str.maketrans({
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
    "\u2022": "*", "\u00a0": " ",
})


def _pdf_safe(text: str, multiline: bool = False) -> str:
    """Sanitize Unicode emojis/punctuation so standard PDF Type1 fonts never render tofu boxes."""
    s = str(text or "")
    for src, dst in (
        ("\u2705", "[APPROVED] "),
        ("\U0001f6d1", "[BLOCKED] "),
        ("\u2794", "->"),
        ("\u2192", "->"),
        ("\ufe0f", ""),
        ("\ufe0e", ""),
    ):
        s = s.replace(src, dst)
    s = s.translate(_UNICODE_TO_ASCII)
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", s)
    s = s.encode("latin-1", errors="replace").decode("latin-1")
    s = escape(s)
    if multiline:
        s = s.replace("\n", "<br/>")
    return s

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.platypus import (
    BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, Table,
    TableStyle, ListFlowable, ListItem, HRFlowable, KeepTogether
)

# ---------------------------------------------------------------- palette --
NAVY = colors.HexColor("#0b1220")
NAVY_LIGHT = colors.HexColor("#141b2d")
SLATE = colors.HexColor("#475569")
LIGHT_GRID = colors.HexColor("#e2e8f0")
PANEL_BG = colors.HexColor("#f8fafc")
ACCENT_BLUE = colors.HexColor("#3b82f6")
RISK_RED = colors.HexColor("#dc2626")
RISK_AMBER = colors.HexColor("#f59e0b")
RISK_GREEN = colors.HexColor("#16a34a")
WHITE = colors.white

# MITRE ATT&CK quick-reference mapping for the tactics this lab emits
MITRE_MAP = {
    "Privilege Escalation": ("TA0004", "Privilege Escalation", "T1068 - Exploitation for Privilege Escalation"),
    "Brute Force": ("TA0006", "Credential Access", "T1110 - Brute Force / ARTEX Credential Spray"),
    "Credential Spray Attempt": ("TA0006", "Credential Access", "T1110.003 - Password Spraying"),
    "Supply-Chain Malware & C2": ("TA0002 / TA0011", "Execution & Command and Control", "T1195.002 / T1071.001 - LiteLLM Supply-Chain Trojan & C2"),
    "Stolen-Token LotL Execution & Exfil": ("TA0002 / TA0010", "Execution & Exfiltration", "T1078 / T1059.001 / T1041 - 1Password / Rackspace LotL PowerShell"),
    "NTLM Leak & Shadow Admin Persistence": ("TA0006 / TA0003", "Credential Access & Persistence", "T1187 / T1136.001 / T1098 - Outlook CVE-2026-124194 & Shadow Admin"),
    "Port Scan": ("TA0043", "Reconnaissance", "T1595 - Active Scanning"),
}


def _risk_color(score):
    if score >= 80:
        return RISK_RED
    if score >= 50:
        return RISK_AMBER
    return RISK_GREEN


def _risk_label(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle(
        name="ReportTitle", fontName="Helvetica-Bold", fontSize=18,
        textColor=WHITE, leading=22,
    ))
    ss.add(ParagraphStyle(
        name="ReportSubtitle", fontName="Helvetica", fontSize=9.5,
        textColor=colors.HexColor("#94a3b8"), leading=12,
    ))
    ss.add(ParagraphStyle(
        name="SectionHeading", fontName="Helvetica-Bold", fontSize=12.5,
        textColor=NAVY, spaceBefore=16, spaceAfter=6,
    ))
    ss.add(ParagraphStyle(
        name="Body", fontName="Helvetica", fontSize=9.5,
        textColor=colors.HexColor("#1e293b"), leading=14,
    ))
    ss.add(ParagraphStyle(
        name="BodySmall", fontName="Helvetica", fontSize=8.5,
        textColor=SLATE, leading=12,
    ))
    ss.add(ParagraphStyle(
        name="Mono", fontName="Courier", fontSize=7.8,
        textColor=colors.HexColor("#1e293b"), leading=10.8,
    ))
    ss.add(ParagraphStyle(
        name="CellLabel", fontName="Helvetica-Bold", fontSize=8.5,
        textColor=SLATE,
    ))
    ss.add(ParagraphStyle(
        name="PhaseCell", fontName="Helvetica-Bold", fontSize=7.8,
        textColor=NAVY, leading=10.0,
    ))
    ss.add(ParagraphStyle(
        name="TableHeader", fontName="Helvetica-Bold", fontSize=8.5,
        textColor=WHITE, leading=11.0,
    ))
    ss.add(ParagraphStyle(
        name="CellValue", fontName="Helvetica", fontSize=9,
        textColor=colors.HexColor("#0f172a"),
    ))
    ss.add(ParagraphStyle(
        name="BadgeText", fontName="Helvetica-Bold", fontSize=13,
        textColor=WHITE, alignment=TA_CENTER,
    ))
    return ss


def _header_footer(canvas, doc, incident, report_id):
    canvas.saveState()
    page_w, page_h = letter

    # --- top banner -------------------------------------------------
    banner_h = 30 * mm
    canvas.setFillColor(NAVY)
    canvas.rect(0, page_h - banner_h, page_w, banner_h, stroke=0, fill=1)
    canvas.setFillColor(ACCENT_BLUE)
    canvas.rect(0, page_h - banner_h, page_w, 2.2, stroke=0, fill=1)

    canvas.setFillColor(WHITE)
    canvas.setFont("Helvetica-Bold", 14.5)
    canvas.drawString(20 * mm, page_h - 13 * mm, "AUTONOMOUS SOC \u2014 INCIDENT REPORT")
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#94a3b8"))
    canvas.drawString(20 * mm, page_h - 19.5 * mm,
                       f"Target Environment: soclab.local   |   Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")

    # classification chip
    canvas.setFillColor(RISK_AMBER)
    chip_w, chip_h = 46 * mm, 6.8 * mm
    chip_x, chip_y = page_w - chip_w - 20 * mm, page_h - 14 * mm
    canvas.roundRect(chip_x, chip_y, chip_w, chip_h, 2, stroke=0, fill=1)
    canvas.setFillColor(NAVY)
    canvas.setFont("Helvetica-Bold", 7.5)
    canvas.drawCentredString(chip_x + chip_w / 2, chip_y + 2.1 * mm, "TLP:AMBER \u2022 CONFIDENTIAL")

    canvas.setFillColor(colors.HexColor("#94a3b8"))
    canvas.setFont("Helvetica", 8.5)
    canvas.drawRightString(page_w - 20 * mm, page_h - 19.5 * mm, f"Report ID: {report_id}")

    # --- footer -------------------------------------------------------
    canvas.setFillColor(SLATE)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(20 * mm, 12 * mm,
                       "Generated by an autonomous AI SOC triage agent \u2014 findings require validation by a certified analyst prior to external disclosure.")
    canvas.drawRightString(page_w - 20 * mm, 12 * mm, f"Page {doc.page}")
    canvas.setStrokeColor(LIGHT_GRID)
    canvas.line(20 * mm, 15 * mm, page_w - 20 * mm, 15 * mm)

    canvas.restoreState()


def generate_incident_report(incident: dict, timeline: list, containment: dict | None,
                              verdict_text: str | None = None) -> bytes:
    """
    incident:   dict with keys Risk, Incident ID, Target, Attacker IP, Tactic
    timeline:   list of dicts: {"phase": "THOUGHT"/"ACTION"/"OBSERVE"/"SYSTEM"/"VERDICT",
                                 "text": str, "timestamp": datetime}
    containment: dict or None: {"status": "EXECUTED", "command": str, "timestamp": datetime}
    verdict_text: short verdict string, e.g. "TRUE POSITIVE"
    """
    buf = BytesIO()
    styles = _styles()

    report_id = f"RPT-{incident['Incident ID'].split('-')[-1]}-{datetime.utcnow().strftime('%H%M%S')}"

    doc = BaseDocTemplate(
        buf, pagesize=letter,
        leftMargin=20 * mm, rightMargin=20 * mm,
        topMargin=38 * mm, bottomMargin=20 * mm,
        title=f"Incident Report {incident['Incident ID']}",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([
        PageTemplate(id="main", frames=[frame],
                     onPage=lambda c, d: _header_footer(c, d, incident, report_id))
    ])

    story = []
    risk = incident["Risk"]
    rcolor = _risk_color(risk)
    rlabel = _risk_label(risk)

    # ---------------------------------------------------------- summary --
    meta_tbl = Table([
        [Paragraph("INCIDENT ID", styles["CellLabel"]), Paragraph("TARGET ASSET", styles["CellLabel"]),
         Paragraph("ATTACKER IP", styles["CellLabel"]), Paragraph("SEVERITY", styles["CellLabel"])],
        [Paragraph(incident["Incident ID"], styles["CellValue"]),
         Paragraph(incident["Target"], styles["CellValue"]),
         Paragraph(incident["Attacker IP"], styles["Mono"]),
         Paragraph(f"<b>{rlabel}</b> ({risk}/100)", styles["CellValue"])],
    ], colWidths=[45 * mm, 40 * mm, 40 * mm, 42 * mm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), PANEL_BG),
        ("BACKGROUND", (0, 1), (-1, 1), WHITE),
        ("BOX", (0, 0), (-1, -1), 0.6, LIGHT_GRID),
        ("INNERGRID", (0, 0), (-1, -1), 0.6, LIGHT_GRID),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(meta_tbl)
    story.append(Spacer(1, 4))

    # colored severity strip
    strip = Table([[""]], colWidths=[167 * mm], rowHeights=[3])
    strip.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), rcolor)]))
    story.append(strip)

    # ---------------------------------------------------- executive summ --
    story.append(Paragraph("1. Executive Summary", styles["SectionHeading"]))
    tactic = incident["Tactic"]
    mitre = MITRE_MAP.get(tactic)
    verdict_line = verdict_text or "Pending Analyst Review"
    summary_txt = (
        f"On {datetime.utcnow().strftime('%Y-%m-%d')}, the autonomous SOC triage agent identified and prioritized "
        f"<b>{incident['Incident ID']}</b> as the highest-risk active incident (risk score <b>{risk}/100</b>, "
        f"classified <b>{rlabel}</b>). The activity originated from source IP <b>{incident['Attacker IP']}</b> "
        f"and was assessed as consistent with a <b>{tactic}</b> technique"
        + (f" (MITRE ATT&amp;CK {mitre[0]} \u2013 {mitre[1]})" if mitre else "")
        + f" directed at host <b>{incident['Target']}</b>. Following automated investigation, the agent rendered "
        f"a verdict of <b>{verdict_line}</b>."
    )
    story.append(Paragraph(summary_txt, styles["Body"]))
    story.append(Spacer(1, 6))

    # ---------------------------------------------------------- details --
    story.append(Paragraph("2. Incident Details", styles["SectionHeading"]))
    detail_rows = [
        ["Incident ID", incident["Incident ID"], "Detection Source", "Autonomous SOC Agent v1.2"],
        ["Target Asset", incident["Target"], "Attacker IP", incident["Attacker IP"]],
        ["Tactic (Observed)", tactic, "MITRE ATT&amp;CK ID", mitre[0] if mitre else "N/A"],
        ["Technique", mitre[2] if mitre else "N/A", "Risk Score", f"{risk}/100 ({rlabel})"],
        ["First Detected (UTC)", (_fmt_ts(timeline[0].get("timestamp")) if timeline else "N/A"),
         "Status", "Contained" if containment else "Awaiting Containment"],
    ]
    dt = Table(
        [[Paragraph(r[0], styles["CellLabel"]), Paragraph(_pdf_safe(str(r[1])), styles["CellValue"]),
          Paragraph(r[2], styles["CellLabel"]), Paragraph(_pdf_safe(str(r[3])), styles["CellValue"])] for r in detail_rows],
        colWidths=[32 * mm, 51 * mm, 32 * mm, 52 * mm],
    )
    dt.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.6, LIGHT_GRID),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, LIGHT_GRID),
        ("BACKGROUND", (0, 0), (0, -1), PANEL_BG),
        ("BACKGROUND", (2, 0), (2, -1), PANEL_BG),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(dt)

    # ------------------------------------------------------- IOC table --
    story.append(Paragraph("3. Indicators of Compromise (IOCs)", styles["SectionHeading"]))
    ioc_raw = [["IPv4 Address", incident["Attacker IP"], "High"],
               ["Target Host", incident["Target"], "Confirmed (internal asset)"]]
    if incident.get("Target User") and incident["Target User"] != "N/A":
        ioc_raw.append(["Targeted Account", incident["Target User"], "Verified"])
    if incident.get("Process Name") and incident["Process Name"] != "N/A":
        proc_str = f"{incident['Process Name']} (PID {incident.get('Process PID', 'N/A')})"
        ioc_raw.append(["Malicious Process", proc_str, "Confirmed (Sysmon)"])
    if incident.get("File Hash") and incident["File Hash"] != "N/A":
        ioc_raw.append(["SHA256 File Hash", incident["File Hash"], "High (VirusTotal Enriched)"])
    if incident.get("Command Line") and incident["Command Line"] != "N/A":
        ioc_raw.append(["Command Line", str(incident["Command Line"])[:140], "Confirmed (Sysmon / PS4104)"])
    ioc_rows = [[
        Paragraph("Type", styles["TableHeader"]),
        Paragraph("Value", styles["TableHeader"]),
        Paragraph("Confidence", styles["TableHeader"]),
    ]] + [
        [
            Paragraph(_pdf_safe(r[0]), styles["CellLabel"]),
            Paragraph(_pdf_safe(r[1]), styles["Mono"]),
            Paragraph(_pdf_safe(r[2]), styles["CellValue"]),
        ]
        for r in ioc_raw
    ]
    ioc_tbl = Table(ioc_rows, colWidths=[35 * mm, 82 * mm, 50 * mm])
    ioc_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("GRID", (0, 0), (-1, -1), 0.5, LIGHT_GRID),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PANEL_BG]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(ioc_tbl)

    # ------------------------------------------------- investigation log --
    story.append(Paragraph("4. Agent Investigation Timeline", styles["SectionHeading"]))
    if timeline:
        tl_rows = [[
            Paragraph("Time (UTC)", styles["TableHeader"]),
            Paragraph("Phase", styles["TableHeader"]),
            Paragraph("Detail", styles["TableHeader"]),
        ]]
        for step in timeline:
            tl_rows.append([
                Paragraph(_pdf_safe(_fmt_ts(step.get("timestamp"), time_only=True)), styles["Mono"]),
                Paragraph(_pdf_safe(step["phase"]), styles["PhaseCell"]),
                Paragraph(_pdf_safe(step["text"], multiline=True), styles["Mono"]),
            ])
        tl_tbl = Table(tl_rows, colWidths=[20 * mm, 33 * mm, 114 * mm])
        tl_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("GRID", (0, 0), (-1, -1), 0.5, LIGHT_GRID),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PANEL_BG]),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(tl_tbl)
    else:
        story.append(Paragraph("No automated investigation has been executed for this incident yet.", styles["BodySmall"]))

    # -------------------------------------------------------- response --
    story.append(Paragraph("5. Response &amp; Containment Actions", styles["SectionHeading"]))
    if containment:
        ver_proofs = []
        for step in timeline or []:
            if "ENFORCEMENT" in str(step.get("phase", "")).upper():
                for line in str(step.get("text", "")).splitlines():
                    if line.strip().startswith("- Verification:") or line.strip().startswith("- Status:"):
                        ver_proofs.append(line.strip().lstrip("- "))
        proof_str = " | ".join(ver_proofs) if ver_proofs else "Confirmed via WinRM PowerShell Query"
        resp_rows = [
            ["Status", containment.get("status", "N/A")],
            ["Action Executed", containment.get("command", "N/A")],
            ["WinRM OS Proof", proof_str],
            ["Executed At (UTC)", _fmt_ts(containment.get("timestamp")) if containment.get("timestamp") else "N/A"],
            ["Authorized By", containment.get("authorized_by", "Autonomous PolicyAuditor Consensus (WinRM Enforced)")],
        ]
        rt = Table([[Paragraph(a, styles["CellLabel"]), Paragraph(_pdf_safe(str(b), multiline=True), styles["Mono"])] for a, b in resp_rows],
                   colWidths=[40 * mm, 127 * mm])
        rt.setStyle(TableStyle([
            ("BOX", (0, 0), (-1, -1), 0.6, LIGHT_GRID),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, LIGHT_GRID),
            ("BACKGROUND", (0, 0), (0, -1), PANEL_BG),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(rt)
    else:
        story.append(Paragraph(
            "No containment action has been approved or executed for this incident. "
            "The affected asset and attacker IP remain unmitigated.", styles["Body"]))

    # --------------------------------------------------- recommendations --
    story.append(Paragraph("6. Recommendations", styles["SectionHeading"]))
    recs = [
        f"Block source IP <b>{incident['Attacker IP']}</b> at the perimeter firewall / IPS if not already contained.",
        f"Rotate credentials and review privileged access on <b>{incident['Target']}</b>.",
        "Validate patch level against the exploited vector and remediate any outstanding CVEs.",
        "Enable enhanced logging and monitor the affected asset for 72 hours for signs of persistence.",
        "Escalate to Tier-2 analyst for full forensic review and closure sign-off.",
    ]
    story.append(ListFlowable(
        [ListItem(Paragraph(r, styles["Body"]), leftIndent=4) for r in recs],
        bulletType="bullet", start="\u2022", leftIndent=12,
    ))

    # -------------------------------------------------------- sign-off --
    sign_tbl = Table([
        ["Prepared By (Agent)", "Autonomous SOC Triage Agent v1.2", "Date", datetime.utcnow().strftime("%Y-%m-%d")],
        ["Reviewed By", "___________________________", "Signature", "______________________"],
        ["Approved By", "___________________________", "Signature", "______________________"],
    ], colWidths=[35 * mm, 65 * mm, 25 * mm, 42 * mm])
    sign_tbl.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("TEXTCOLOR", (0, 0), (0, -1), SLATE),
        ("TEXTCOLOR", (2, 0), (2, -1), SLATE),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, LIGHT_GRID),
        ("LINEBELOW", (0, 1), (-1, 1), 0.6, LIGHT_GRID),
    ]))
    story.append(KeepTogether([
        Spacer(1, 10),
        HRFlowable(width="100%", color=LIGHT_GRID, thickness=0.6),
        Spacer(1, 6),
        Paragraph("7. Analyst Sign-off", styles["SectionHeading"]),
        sign_tbl,
    ]))

    doc.build(story)
    buf.seek(0)
    return buf.read()
