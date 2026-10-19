"""Evidence export (F8): CSV and PDF files for the auditor."""
from __future__ import annotations

import csv
import hashlib
import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models import Evidence
from app.services.evidence import verify_record

CSV_COLUMNS = [
    "id", "collected_at", "source", "device_ip", "device_name", "check_id", "title", "standard_ref",
    "result", "previous_result", "drift", "observed_value", "expected_value", "scan_run_id",
    "prev_hash", "content_hash", "hash_valid",
]


def to_csv(rows: list[Evidence]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for e in rows:
        w.writerow([
            e.public_id, e.collected_at, e.source, e.device_ip, e.device_name, e.check_id, e.title,
            e.standard_ref, e.result, e.previous_result or "", e.drift, _safe_cell(e.observed_value),
            _safe_cell(e.expected_value), e.scan_run_id, e.prev_hash, e.content_hash,
            "yes" if verify_record(e) else "NO",
        ])
    return buf.getvalue().encode("utf-8-sig")  # BOM so Excel opens UTF-8 correctly


def _safe_cell(v: str | None) -> str:
    """Neutralise spreadsheet formula injection (=, +, -, @ at the start of a cell)."""
    v = v or ""
    return "'" + v if v[:1] in ("=", "+", "-", "@") else v


def to_pdf(rows: list[Evidence], *, period: str, filters: str, chain: dict, generated_by: str) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm,
                            topMargin=12 * mm, bottomMargin=12 * mm, title="SentinelProof evidence export")
    styles = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=7, leading=8.5)
    mono = ParagraphStyle("mono", parent=small, fontName="Courier", fontSize=6, leading=7)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    passed = sum(1 for e in rows if e.result == "pass")
    failed = sum(1 for e in rows if e.result == "fail")
    invalid = [e.public_id for e in rows if not verify_record(e)]
    digest = hashlib.sha256("".join(e.content_hash for e in rows).encode()).hexdigest()

    story = [
        Paragraph("SentinelProof - Evidence export", styles["Title"]),
        Paragraph(f"Period: <b>{period}</b> &nbsp; Filters: {filters or 'none'}", styles["BodyText"]),
        Paragraph(f"Generated {now} by {generated_by}. Records: {len(rows)} ({passed} pass, {failed} fail).",
                  styles["BodyText"]),
        Paragraph(
            f"Integrity: record hashes {'all valid' if not invalid else 'INVALID for ' + ', '.join(invalid[:20])}; "
            f"full evidence chain {'verified' if chain.get('valid') else 'NOT VALID'} "
            f"({chain.get('total_records')} records, head {chain.get('head_hash', '')[:30]}...).",
            styles["BodyText"]),
        Paragraph(f"Export digest (SHA-256 of the listed content hashes): <font face='Courier'>{digest}</font>",
                  small),
        Spacer(1, 6),
    ]
    header = ["ID", "Collected (UTC)", "Device", "Check", "Result", "Drift", "Observed", "Content hash"]
    data = [header]
    for e in rows:
        data.append([
            e.public_id, e.collected_at, Paragraph(f"{_esc(e.device_name)}<br/>{e.device_ip}", small),
            Paragraph(f"<b>{e.check_id}</b> {_esc(e.title)}<br/><i>{_esc(e.standard_ref or '')}</i>", small),
            e.result.upper(), e.drift, Paragraph(_esc((e.observed_value or "")[:300]), small),
            Paragraph(e.content_hash, mono),
        ])
    table = Table(data, repeatRows=1, colWidths=[17 * mm, 28 * mm, 34 * mm, 62 * mm, 14 * mm, 20 * mm, 62 * mm,
                                                 36 * mm])
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2a44")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#c8ccd4")),
    ]
    for i, e in enumerate(rows, start=1):
        if e.result == "fail":
            style.append(("TEXTCOLOR", (4, i), (4, i), colors.HexColor("#b42318")))
        elif e.result == "pass":
            style.append(("TEXTCOLOR", (4, i), (4, i), colors.HexColor("#067647")))
    table.setStyle(TableStyle(style))
    story.append(table)
    doc.build(story)
    return buf.getvalue()


def _esc(s: str | None) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
