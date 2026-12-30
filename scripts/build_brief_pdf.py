#!/usr/bin/env python3
"""Render the daily assessment (threatwatch/data/latest.json → "report") as a PDF.

Writes threatwatch/pdf/<edition>.pdf, the file linked from the brief page, the morning email
and the review pull request. Each of the six sections starts on its own page, in the layout
of the Executive Global Cyber Assessment (navy headings, teal section labels, navy table
headers). Text is taken from the same JSON the website renders, so the PDF never says
anything the page does not.

Requires reportlab (pip install "reportlab>=4,<6"). Never blocks publication: on any error
the script prints the reason and exits 1, and the workflow carries on.

Usage:  python scripts/build_brief_pdf.py [path/to/brief.json] [--out path.pdf]
"""
from __future__ import annotations

import json
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "threatwatch" / "data"
PDF_DIR = ROOT / "threatwatch" / "pdf"
KEEP_DAYS = 120

NAVY = "#14304f"
TEAL = "#0f7c86"
INK = "#1f2933"
MUTED = "#5b6b7d"
ZEBRA = "#eef3f8"
RULE = "#0f7c86"

FONT, FONT_B = "Helvetica", "Helvetica-Bold"


def _fonts() -> None:
    """Use DejaVu Sans when present (full Unicode: arrows, accented names); else the built-in Helvetica."""
    global FONT, FONT_B
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    for base in ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu"):
        reg, bold = Path(base) / "DejaVuSans.ttf", Path(base) / "DejaVuSans-Bold.ttf"
        if reg.exists() and bold.exists():
            pdfmetrics.registerFont(TTFont("DejaVu", str(reg)))
            pdfmetrics.registerFont(TTFont("DejaVu-Bold", str(bold)))
            from reportlab.lib.fonts import addMapping
            addMapping("DejaVu", 0, 0, "DejaVu")
            addMapping("DejaVu", 1, 0, "DejaVu-Bold")
            FONT, FONT_B = "DejaVu", "DejaVu-Bold"
            return


def _plain(t: str) -> str:
    if FONT == "Helvetica":   # WinAnsi only
        t = t.replace("→", "->").replace("≥", ">=").replace("≤", "<=")
        t = t.encode("cp1252", "replace").decode("cp1252")
    return t


LINK = re.compile(r"\[([^\]]{1,200})\]\((https://[^)\s]{1,500})\)")


def rich(text: str) -> str:
    """**bold** and [label](https://…) → reportlab paragraph markup; everything else escaped."""
    out, pos = [], 0
    for m in LINK.finditer(text):
        out.append(_bold(text[pos:m.start()]))
        out.append(f'<link href="{escape(m.group(2), {chr(34): "&quot;"})}" color="{TEAL}">{_bold(m.group(1))}</link>')
        pos = m.end()
    out.append(_bold(text[pos:]))
    return "".join(out)


def _bold(t: str) -> str:
    parts = _plain(t).split("**")
    return "".join(f"<b>{escape(p)}</b>" if i % 2 else escape(p) for i, p in enumerate(parts))


def build(brief: dict, out: Path) -> Path:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import LETTER
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import (KeepTogether, LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
                                    TableStyle)

    _fonts()
    rep = brief["report"]
    ed = date.fromisoformat(brief["edition"])
    short = f"{ed.day} {ed.strftime('%b').upper()} {ed.year}"
    st = {
        "kicker": ParagraphStyle("k", fontName=FONT_B, fontSize=10.5, textColor=colors.HexColor(TEAL), leading=14,
                                 spaceAfter=4),
        "title": ParagraphStyle("t", fontName=FONT_B, fontSize=24, textColor=colors.HexColor(NAVY), leading=28,
                                spaceAfter=10),
        "h1": ParagraphStyle("h1", fontName=FONT_B, fontSize=17, textColor=colors.HexColor(NAVY), leading=21,
                             spaceAfter=10),
        "meta": ParagraphStyle("m", fontName=FONT, fontSize=9.5, textColor=colors.HexColor(MUTED), leading=13,
                               spaceAfter=10),
        "p": ParagraphStyle("p", fontName=FONT, fontSize=10, textColor=colors.HexColor(INK), leading=14.2,
                            spaceAfter=7, alignment=TA_LEFT),
        "sub": ParagraphStyle("s", fontName=FONT_B, fontSize=11, textColor=colors.HexColor(TEAL), leading=14,
                              spaceBefore=6, spaceAfter=4),
        "th": ParagraphStyle("th", fontName=FONT_B, fontSize=8.6, textColor=colors.white, leading=11),
        "td": ParagraphStyle("td", fontName=FONT, fontSize=8.6, textColor=colors.HexColor(INK), leading=11.4),
        "ref": ParagraphStyle("r", fontName=FONT, fontSize=9, textColor=colors.HexColor(TEAL), leading=13),
    }
    width = LETTER[0] - 1.6 * inch

    def table(bl: dict):
        cols = bl["columns"]
        n = len(cols)
        weights = {2: [0.32, 0.68], 3: [0.24, 0.36, 0.40], 4: [0.2, 0.14, 0.33, 0.33],
                   5: [0.22, 0.12, 0.12, 0.27, 0.27], 6: [0.21, 0.12, 0.08, 0.15, 0.13, 0.31]}[n]
        if n == 3 and cols[0] in ("Time",):
            weights = [0.16, 0.30, 0.54]
        if n == 3 and cols[1].startswith("CVSS"):
            weights = [0.28, 0.17, 0.55]
        data = [[Paragraph(_bold(c), st["th"]) for c in cols]]
        data += [[Paragraph(rich(c), st["td"]) for c in row] for row in bl["rows"]]
        t = LongTable(data, colWidths=[w * width for w in weights], repeatRows=1)
        style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
                 ("LINEBELOW", (0, 0), (-1, 0), 1.2, colors.HexColor(TEAL)),
                 ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                 ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6)]
        for i in range(1, len(data)):
            if i % 2 == 1:
                style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor(ZEBRA)))
        t.setStyle(TableStyle(style))
        return t

    def para(bl: dict):
        text = bl["text"].strip()
        m = re.fullmatch(r"\*\*([^*]{1,80}?)\.?\*\*", text)
        if m:   # a bold-only short paragraph is a sub-heading
            return Paragraph(_bold(m.group(1)), st["sub"])
        return Paragraph(rich(text), st["p"])

    story = [Paragraph(_bold(f"DAILY EXECUTIVE INTELLIGENCE / {ed.day} {ed.strftime('%B').upper()} {ed.year}"),
                       st["kicker"]),
             Paragraph(_bold(" ".join(rep.get("title") or [])).title().replace("And", "and"), st["title"]),
             Paragraph(_bold(f"{rep.get('dateLabel', '')} | {rep.get('window', '')} | {rep.get('prepared', '')}"),
                       st["meta"]),
             Paragraph(rich("**Source note:** " + rep.get("sourceNote", "")), st["meta"])]
    for n, sec in enumerate(rep.get("sections") or []):
        if n:
            story.append(PageBreak())
        story.append(Paragraph(_bold(f"{int(sec.get('num') or n + 1):02d} / {sec.get('title', '').upper()}"),
                               st["kicker"]))
        if n:
            story.append(Paragraph(_bold(sec.get("title", "")), st["h1"]))
        else:
            story.append(Spacer(1, 2))
        for bl in sec.get("blocks") or []:
            if bl.get("type") == "table":
                story.append(table(bl))
                story.append(Spacer(1, 9))
            elif bl.get("type") == "p":
                story.append(para(bl))
    refs = [r for r in rep.get("references") or [] if str(r.get("url", "")).startswith("https://")]
    if refs:
        story.append(Spacer(1, 10))
        block = [Paragraph(_bold("Primary public references"), st["sub"])]
        block += [Paragraph(f'<link href="{escape(r["url"], {chr(34): "&quot;"})}">{_bold(r.get("label", r["url"]))}</link>',
                            st["ref"]) for r in refs[:25]]
        story.append(KeepTogether(block[:6]))
        story += block[6:]
    story.append(Spacer(1, 12))
    story.append(Paragraph(_bold(
        "Public-source intelligence compiled automatically by Aegis ThreatWatch and approved by an Aegis analyst before "
        "publication. Business impacts are conditional assessments, not confirmed organizational losses or exposure. "
        "Owners, impact pathways and measures are recommendations."), st["meta"]))

    def frame(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor(RULE))
        canvas.setLineWidth(0.8)
        canvas.line(0.75 * inch, 0.72 * inch, LETTER[0] - 0.75 * inch, 0.72 * inch)
        canvas.setFont(FONT, 8)
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.drawString(0.8 * inch, 0.52 * inch, _plain(f"PUBLIC-SOURCE INTELLIGENCE  |  {short}  |  AEGIS THREATWATCH"))
        canvas.drawRightString(LETTER[0] - 0.8 * inch, 0.52 * inch, str(doc.page))
        canvas.restoreState()

    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".pdf.tmp")
    doc = SimpleDocTemplate(str(tmp), pagesize=LETTER, leftMargin=0.8 * inch, rightMargin=0.8 * inch,
                            topMargin=0.8 * inch, bottomMargin=0.95 * inch,
                            title=" ".join(rep.get("title") or []) + f" — {brief['edition']}",
                            author="Aegis Cyber Solutions · ThreatWatch",
                            subject=rep.get("window", ""), creator="Aegis ThreatWatch")
    doc.build(story, onFirstPage=frame, onLaterPages=frame)
    tmp.replace(out)
    return out


def prune(now: date) -> None:
    for p in PDF_DIR.glob("20??-??-??.pdf"):
        try:
            if date.fromisoformat(p.stem) < now - timedelta(days=KEEP_DAYS):
                p.unlink()
        except ValueError:
            continue


def main(argv: list[str]) -> int:
    src = Path(argv[0]) if argv and not argv[0].startswith("--") else DATA / "latest.json"
    try:
        brief = json.loads(src.read_text(encoding="utf-8"))
        if not (brief.get("report") or {}).get("sections"):
            print(f"{src}: no report to render; PDF not written.", file=sys.stderr)
            return 1
        out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else PDF_DIR / f"{brief['edition']}.pdf"
        build(brief, out)
        if "--out" not in argv:
            prune(datetime.now(timezone.utc).date())
        print(f"PDF written: {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out} "
              f"({out.stat().st_size // 1024} KB)")
        return 0
    except Exception as exc:  # never blocks publication
        print(f"PDF not written: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
