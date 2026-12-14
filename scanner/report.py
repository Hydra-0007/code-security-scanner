"""Builds the Word (.docx) report for a finished scan."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from io import BytesIO

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.opc.constants import RELATIONSHIP_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

from . import config, db, guidance, taxonomy
from .models import BAD_PRACTICE, DEPENDENCY, SECRET, SECURITY, SEVERITIES, SEVERITY_RANK
from .tools.dependencies import recommended_upgrade

SEVERITY_COLORS = {
    "Critical": "7F1D1D",
    "High": "DC2626",
    "Medium": "EA580C",
    "Low": "2E7D32",
    "Info": "1D4ED8",
}
HEADER_FILL = "1F3A5F"
LIGHT_FILL = "EEF2F7"
CODE_FILL = "F4F4F4"
ACCENT = RGBColor(0x1F, 0x3A, 0x5F)
MUTED = RGBColor(0x5F, 0x6B, 0x7D)
CATEGORY_LABELS = {
    SECURITY: "Security weakness in the code",
    SECRET: "Hardcoded secret",
    DEPENDENCY: "Vulnerable third-party dependency",
    BAD_PRACTICE: "Bad practice / code quality",
}
SEVERITY_MEANING = {
    "Critical": "Likely exploitable with severe impact, for example remote code execution. Fix immediately.",
    "High": "Serious weakness such as SQL injection or a leaked credential. Fix before the next release.",
    "Medium": "Weakness that needs specific conditions to exploit, or weakens other defences. Plan a fix.",
    "Low": "Minor weakness or hardening gap. Fix when the code is next changed.",
    "Info": "Observation or hint that needs a quick manual check.",
}
MAX_LOCATIONS = 50
MAX_EXAMPLES = 2
MAX_NOTES = 3
DEPENDENCY_IMPACT = (
    "Known vulnerabilities are published with technical details, and attack tools often follow soon "
    "after, so they are among the easiest weaknesses to exploit. The effect depends on each "
    "vulnerability: the summaries below name the type, such as denial of service, cross-site scripting "
    "or code execution. A vulnerability usually matters only if your code uses the affected part of the "
    "package, so check how each package is used when deciding what to fix first."
)
DEPENDENCY_REMEDIATION = (
    "Upgrade each package to at least the version in the \"Upgrade to\" column, update the lock file and "
    "run your tests.",
    "If the package is pulled in by another package (a transitive dependency), upgrade that parent "
    "package, or use your package manager's override or resolution setting.",
    "If no fixed version exists, replace the package or apply the workaround from the advisory. The "
    "dashboard links to each advisory on osv.dev.",
    "Scan again to confirm the vulnerabilities are gone.",
)
QUALITY_IMPACT = (
    "Complex or inconsistent code is harder to review and test, so security bugs are more likely to be "
    "added and missed. Some of these issues can also cause errors or unexpected behaviour in production."
)
QUALITY_REMEDIATION = (
    "Fix these issues when the affected code is next changed, starting with the highest severity. The "
    "Recommendation column describes the change for each issue."
)

_INVALID_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def clean(value) -> str:
    """python-docx rejects control characters, which can appear in scanned source code."""
    return _INVALID_XML.sub("", "" if value is None else str(value))


# ---------------------------------------------------------------- low-level helpers

# Word is strict about the order of child elements, so shading is inserted before these.
_TCPR_AFTER_SHD = ("w:noWrap", "w:tcMar", "w:textDirection", "w:tcFitText", "w:vAlign", "w:hideMark",
                   "w:headers", "w:cellIns", "w:cellDel", "w:cellMerge", "w:tcPrChange")
_PPR_AFTER_SHD = ("w:tabs", "w:suppressAutoHyphens", "w:kinsoku", "w:wordWrap", "w:overflowPunct",
                  "w:topLinePunct", "w:autoSpaceDE", "w:autoSpaceDN", "w:bidi", "w:adjustRightInd",
                  "w:snapToGrid", "w:spacing", "w:ind", "w:contextualSpacing", "w:mirrorIndents",
                  "w:suppressOverlap", "w:jc", "w:textDirection", "w:textAlignment", "w:textboxTightWrap",
                  "w:outlineLvl", "w:divId", "w:cnfStyle", "w:rPr", "w:sectPr", "w:pPrChange")


def _shade(element, fill: str, successors: tuple[str, ...]) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    element.insert_element_before(shd, *successors)


def _shade_cell(cell, fill: str) -> None:
    _shade(cell._tc.get_or_add_tcPr(), fill, _TCPR_AFTER_SHD)


def _row_flags(row, header: bool = False) -> None:
    """Keep each row on one page; repeat header rows on every page."""
    tr_pr = row._tr.get_or_add_trPr()
    cant_split = OxmlElement("w:cantSplit")
    cant_split.set(qn("w:val"), "true")
    tr_pr.append(cant_split)  # schema order: cantSplit before tblHeader
    if header:
        flag = OxmlElement("w:tblHeader")
        flag.set(qn("w:val"), "true")
        tr_pr.append(flag)


def _set_widths(table, widths_cm: list[float]) -> None:
    table.autofit = False
    for index, width in enumerate(widths_cm):
        table.columns[index].width = Cm(width)  # grid widths, used by LibreOffice and Word
    for row in table.rows:
        for index, width in enumerate(widths_cm):
            row.cells[index].width = Cm(width)


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    return f"{count:,} {singular if count == 1 else (plural or singular + 's')}"


def _cell_text(cell, text, bold: bool = False, color: RGBColor | None = None, size: float = 9,
               align=None, font: str | None = None) -> None:
    cell.text = ""
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_after = Pt(0)
    if align is not None:
        paragraph.alignment = align
    run = paragraph.add_run(clean(text))
    run.bold = bold
    run.font.size = Pt(size)
    if font:
        run.font.name = font
    if color is not None:
        run.font.color.rgb = color


def _table(doc, headers: list[str], rows: list[list], widths: list[float], severity_col: int | None = None,
           mono_cols: tuple[int, ...] = ()):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for cell, header in zip(table.rows[0].cells, headers):
        _cell_text(cell, header, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF))
        _shade_cell(cell, HEADER_FILL)
    _row_flags(table.rows[0], header=True)
    for values in rows:
        row = table.add_row()
        _row_flags(row)
        cells = row.cells
        for index, value in enumerate(values):
            if index == severity_col and value in SEVERITY_COLORS:
                _cell_text(cells[index], value, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF))
                _shade_cell(cells[index], SEVERITY_COLORS[value])
            else:
                _cell_text(cells[index], value, font="Consolas" if index in mono_cols else None,
                           size=8.5 if index in mono_cols else 9)
    _set_widths(table, widths)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return table


def _key_value_table(doc, pairs: list[tuple[str, str]], widths=(4.6, 12.4)):
    table = doc.add_table(rows=0, cols=2)
    table.style = "Table Grid"
    for key, value in pairs:
        row = table.add_row()
        _row_flags(row)
        cells = row.cells
        _cell_text(cells[0], key, bold=True)
        _shade_cell(cells[0], LIGHT_FILL)
        if key == "Severity" and value in SEVERITY_COLORS:
            _cell_text(cells[1], value, bold=True, color=RGBColor(0xFF, 0xFF, 0xFF))
            _shade_cell(cells[1], SEVERITY_COLORS[value])
        else:
            _cell_text(cells[1], value)
    _set_widths(table, list(widths))
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return table


def _add_field(paragraph, instruction: str, size: float = 8) -> None:
    run = paragraph.add_run()
    run.font.size = Pt(size)
    begin = OxmlElement("w:fldChar")
    begin.set(qn("w:fldCharType"), "begin")
    text = OxmlElement("w:instrText")
    text.set(qn("xml:space"), "preserve")
    text.text = instruction
    separate = OxmlElement("w:fldChar")
    separate.set(qn("w:fldCharType"), "separate")
    placeholder = OxmlElement("w:t")
    placeholder.text = "1"
    end = OxmlElement("w:fldChar")
    end.set(qn("w:fldCharType"), "end")
    for element in (begin, text, separate, placeholder, end):
        run._r.append(element)


def _hyperlink(paragraph, url: str, text: str | None = None) -> None:
    url = clean(url)
    rel_id = paragraph.part.relate_to(url, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
    link = OxmlElement("w:hyperlink")
    link.set(qn("r:id"), rel_id)
    run = OxmlElement("w:r")
    props = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "1D4ED8")
    size = OxmlElement("w:sz")
    size.set(qn("w:val"), "17")
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    props.extend([color, size, underline])  # schema order: color, sz, u
    run.append(props)
    label = OxmlElement("w:t")
    label.text = clean(text or url)
    label.set(qn("xml:space"), "preserve")
    run.append(label)
    link.append(run)
    paragraph._p.append(link)


def _code_block(doc, start: int, code: str, highlight: tuple[int, int]) -> None:
    if not code:
        return
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(6)
    paragraph.paragraph_format.left_indent = Cm(0.2)
    _shade(paragraph._p.get_or_add_pPr(), CODE_FILL, _PPR_AFTER_SHD)
    lines = code.split("\n")
    width = len(str(start + len(lines)))
    for offset, line in enumerate(lines):
        number = start + offset
        run = paragraph.add_run(clean(f"{number:>{width}} | {line}"))
        run.font.name = "Consolas"
        run.font.size = Pt(8)
        if highlight[0] <= number <= highlight[1]:
            run.bold = True
            run.font.color.rgb = RGBColor(0x99, 0x1B, 0x1B)
        if offset < len(lines) - 1:
            run.add_break()


def _section_label(doc, text: str) -> None:
    """A small heading inside a finding, such as Summary, Impact or Remediation."""
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(6)
    paragraph.paragraph_format.space_after = Pt(2)
    paragraph.paragraph_format.keep_with_next = True  # never leave a label alone at the bottom of a page
    run = paragraph.add_run(text)
    run.bold = True
    run.font.size = Pt(10.5)
    run.font.color.rgb = ACCENT


def _add_rich_text(paragraph, text: str) -> None:
    """Add text, showing `code` (Markdown backticks in scanner messages) in a code font."""
    text = clean(text)
    parts = text.split("`")
    if len(parts) % 2 == 0:  # unmatched backtick: show the text as it is
        parts = [text]
    for index, part in enumerate(parts):
        if not part:
            continue
        run = paragraph.add_run(part)
        if index % 2:
            run.font.name = "Consolas"
            run.font.size = Pt(9)


def _text_paragraph(doc, text: str) -> None:
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(4)
    _add_rich_text(paragraph, text)


def _bullets(doc, items) -> None:
    for item in items:
        paragraph = doc.add_paragraph(style="List Bullet")
        paragraph.paragraph_format.space_after = Pt(2)
        _add_rich_text(paragraph, item)


def _shorten(text: str, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


# ---------------------------------------------------------------- charts

def _bar_chart(labels: list[str], values: list[int], colors: list[str], title: str, horizontal: bool = False,
               height: float = 2.6) -> BytesIO:
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.figure import Figure

    figure = Figure(figsize=(6.4, height), dpi=200)
    FigureCanvasAgg(figure)
    axes = figure.add_subplot(1, 1, 1)
    positions = range(len(labels))
    if horizontal:
        bars = axes.barh(list(positions), values, color=colors)
        axes.set_yticks(list(positions), labels, fontsize=7)
        axes.invert_yaxis()
        axes.xaxis.set_visible(False)
        for bar, value in zip(bars, values):
            axes.text(bar.get_width(), bar.get_y() + bar.get_height() / 2, f" {value}", va="center", fontsize=7)
    else:
        bars = axes.bar(list(positions), values, color=colors, width=0.6)
        axes.set_xticks(list(positions), labels, fontsize=8)
        axes.yaxis.set_visible(False)
        for bar, value in zip(bars, values):
            axes.text(bar.get_x() + bar.get_width() / 2, bar.get_height(), str(value), ha="center",
                      va="bottom", fontsize=8)
        axes.set_ylim(0, max(values + [1]) * 1.2)
    for side in ("top", "right", "left") if not horizontal else ("top", "right", "bottom"):
        axes.spines[side].set_visible(False)
    axes.set_title(title, fontsize=9, loc="left", color="#1F3A5F")
    figure.tight_layout()
    buffer = BytesIO()
    figure.savefig(buffer, format="png")
    buffer.seek(0)
    return buffer


# ---------------------------------------------------------------- data preparation

def _location(finding: dict) -> str:
    if not finding.get("file"):
        return "-"
    return f"{finding['file']}:{finding['line']}" if finding.get("line") else finding["file"]


def _issue_groups(findings: list[dict]) -> list[dict]:
    """Group security findings and secrets by type of weakness, most severe first."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for finding in findings:
        if finding["category"] in (SECURITY, SECRET):
            groups[(finding["category"], finding["title"])].append(finding)
    result = []
    for (category, title), items in groups.items():
        items.sort(key=lambda f: (f["severity_rank"], f["file"], f["line"]))
        cwes = list(dict.fromkeys(f["cwe"] for f in items if f["cwe"]))
        owasp = next((f["owasp"] for f in items if f["owasp"]), "")
        result.append({
            "category": category,
            "title": title,
            "cwe": ", ".join(cwes),
            "items": items,
            "severity": items[0]["severity"],
            "rank": items[0]["severity_rank"],
            "owasp": owasp,
            "files": len({f["file"] for f in items}),
            # Summary, impact and remediation texts. Chosen when the report is built, so
            # reports for older scans get them too.
            "guidance": guidance.for_issue(title, taxonomy.cwe_numbers(cwes), owasp),
        })
    result.sort(key=lambda g: (g["rank"], -len(g["items"]), g["title"]))
    for number, group in enumerate(result, start=1):
        group["id"] = f"F-{number:02d}"
    return result


def _scanner_notes(items: list[dict]) -> tuple[list[tuple[str, str]], int]:
    """Distinct scanner messages with the first place each one was reported, and how many were left out."""
    notes: dict[str, str] = {}
    for finding in items:
        message = " ".join(str(finding["message"] or "").split())
        if message and message not in notes:
            notes[message] = _location(finding)
    shown = list(notes.items())[:MAX_NOTES]
    return [(_shorten(message, 420), location) for message, location in shown], len(notes) - len(shown)


def _headline_fix(group: dict) -> str:
    guide = group["guidance"]
    if guide.specific:
        return guide.remediation[0]
    return f"Follow the scanner notes in {group['id']} (section 4)."


def _owasp_short(label: str) -> str:
    """'A05:2025 - Injection' becomes 'A05 Injection' (the table header already names the 2025 list)."""
    match = re.match(r"(A\d{2}):2025 - (.+)", label or "")
    return f"{match.group(1)} {match.group(2)}" if match else "Not mapped"


def _overall_risk(findings: list[dict]) -> str:
    ranks = [f["severity_rank"] for f in findings if f["category"] != BAD_PRACTICE]
    return SEVERITIES[min(ranks)] if ranks else "None found"


def _languages_text(inventory: dict, limit: int = 8) -> str:
    languages = inventory.get("languages", {})
    names = [f"{name} ({_plural(info['files'], 'file')})" for name, info in list(languages.items())[:limit]]
    if len(languages) > limit:
        names.append(f"and {len(languages) - limit} more")
    return ", ".join(names) or "No recognised source files"


def _fmt_time(value: str | None) -> str:
    if not value:
        return "-"
    try:
        moment = datetime.fromisoformat(value).astimezone()
    except ValueError:
        return value
    return moment.strftime("%d %b %Y, %H:%M")


# ---------------------------------------------------------------- report sections

def _setup_document() -> Document:
    doc = Document()
    section = doc.sections[0]
    section.page_width, section.page_height = Cm(21.0), Cm(29.7)
    for side in ("left_margin", "right_margin"):
        setattr(section, side, Cm(2.0))
    section.top_margin, section.bottom_margin = Cm(2.0), Cm(1.8)
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10)
    normal.element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), "Calibri")
    for level, size in ((1, 15), (2, 12), (3, 10.5)):
        style = styles[f"Heading {level}"]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.color.rgb = ACCENT
    return doc


def _footer(doc, project: str) -> None:
    paragraph = doc.sections[0].footer.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = paragraph.add_run(clean(f"{project} - Source code security review - Confidential - Page "))
    run.font.size = Pt(8)
    _add_field(paragraph, "PAGE")
    paragraph.add_run(" of ").font.size = Pt(8)
    _add_field(paragraph, "NUMPAGES")


def _cover(doc, scan: dict, open_findings: list[dict], versions: dict) -> None:
    for _ in range(4):
        doc.add_paragraph()
    title = doc.add_paragraph()
    run = title.add_run("Source Code Security Review")
    run.bold = True
    run.font.size = Pt(26)
    run.font.color.rgb = ACCENT
    subtitle = doc.add_paragraph()
    run = subtitle.add_run(clean(scan["name"]))
    run.font.size = Pt(16)
    doc.add_paragraph()
    inventory = scan["inventory"]
    tools = ", ".join(f"{t['label'].split(' (')[0]} {t['version']}" for t in versions.values() if t["version"])
    source_kind = {"path": "folder on this computer", "zip": "uploaded ZIP file", "folder": "uploaded folder"}
    _key_value_table(doc, [
        ("Project", scan["name"]),
        ("Source", f"{scan['source_label']} ({source_kind.get(scan['source_type'], scan['source_type'])})"),
        ("Scan ID", str(scan["id"])),
        ("Scan date", _fmt_time(scan["started_at"] or scan["created_at"])),
        ("Report generated", datetime.now(timezone.utc).astimezone().strftime("%d %b %Y, %H:%M")),
        ("Files scanned", f"{_plural(inventory.get('file_count', 0), 'file')} "
                          f"({_plural(inventory.get('line_count', 0), 'line')} of code)"),
        ("Languages", _languages_text(inventory)),
        ("Overall risk", _overall_risk(open_findings)),
        ("Scanners", tools or "-"),
    ])
    note = doc.add_paragraph()
    note.paragraph_format.space_before = Pt(18)
    run = note.add_run(
        "Confidential. This report lists security weaknesses in the scanned code. "
        "Share it only with people who need it to fix them."
    )
    run.italic = True
    run.font.size = Pt(9)
    doc.add_page_break()


def _executive_summary(doc, scan: dict, open_findings: list[dict], groups: list[dict]) -> None:
    doc.add_heading("1. Executive summary", level=1)
    counts = Counter(f["severity"] for f in open_findings)
    categories = Counter(f["category"] for f in open_findings)
    inventory = scan["inventory"]
    risk = _overall_risk(open_findings)
    paragraph = doc.add_paragraph()
    paragraph.add_run("Overall risk: ").bold = True
    run = paragraph.add_run(risk.upper())
    run.bold = True
    if risk in SEVERITY_COLORS:
        run.font.color.rgb = RGBColor.from_string(SEVERITY_COLORS[risk])
    severity_text = ", ".join(f"{counts.get(sev, 0)} {sev.lower()}" for sev in SEVERITIES)
    breakdown = [
        _plural(categories.get(SECURITY, 0), "security weakness", "security weaknesses") + " in the code",
        _plural(categories.get(SECRET, 0), "hardcoded secret"),
        _plural(categories.get(DEPENDENCY, 0), "known vulnerability", "known vulnerabilities")
        + " in third-party libraries",
        _plural(categories.get(BAD_PRACTICE, 0), "bad practice") + " that make the code harder to maintain",
    ]
    doc.add_paragraph(clean(
        f"An automated static review of \"{scan['name']}\" analysed {_plural(inventory.get('file_count', 0), 'file')} "
        f"({_plural(inventory.get('line_count', 0), 'line')} of code). It found "
        f"{_plural(len(open_findings), 'open issue')} ({severity_text}): "
        f"{', '.join(breakdown[:-1])} and {breakdown[-1]}."
    ))
    _table(doc, ["Severity", "Open issues", "What it means"],
           [[sev, str(counts.get(sev, 0)), SEVERITY_MEANING[sev]] for sev in SEVERITIES],
           widths=[2.6, 2.4, 12.0], severity_col=0)
    if open_findings:
        doc.add_picture(_bar_chart(list(SEVERITIES), [counts.get(s, 0) for s in SEVERITIES],
                                   ["#" + SEVERITY_COLORS[s] for s in SEVERITIES], "Open issues by severity"),
                        width=Cm(16.5))
        owasp = Counter(f["owasp"] for f in open_findings if f["owasp"])
        if owasp:
            labels = sorted(owasp)
            doc.add_picture(_bar_chart(labels, [owasp[label] for label in labels], ["#1F3A5F"] * len(labels),
                                       "Security issues by OWASP Top 10:2025 category", horizontal=True,
                                       height=0.35 * len(labels) + 0.9), width=Cm(16.5))
    priority = [g for g in groups if g["category"] in (SECURITY, SECRET)][:5]
    if priority:
        doc.add_heading("Fix these first", level=2)
        for group in priority:
            item = doc.add_paragraph(style="List Bullet")
            item.paragraph_format.space_after = Pt(4)
            item.add_run(clean(f"{group['id']} {group['title']}")).bold = True
            item.add_run(f" ({group['severity']}, {_plural(len(group['items']), 'occurrence')})")
            item.add_run().add_break()
            item.add_run("Impact: ").italic = True
            item.add_run(group["guidance"].impact_short + ".")
            item.add_run().add_break()
            item.add_run("Remediation: ").italic = True
            _add_rich_text(item, _headline_fix(group))
    dependencies = [f for f in open_findings if f["category"] == DEPENDENCY]
    if dependencies:
        packages = {(f["extra"].get("package"), f["extra"].get("version")) for f in dependencies}
        item = doc.add_paragraph(style="List Bullet")
        item.add_run("Vulnerable dependencies").bold = True
        item.add_run(f": upgrade {_plural(len(packages), 'third-party package')} with "
                     f"{_plural(len(dependencies), 'known vulnerability', 'known vulnerabilities')} (see section 5).")
    doc.add_page_break()


def _scope(doc, scan: dict, versions: dict) -> None:
    doc.add_heading("2. Scope and method", level=1)
    inventory = scan["inventory"]
    doc.add_paragraph(clean(
        f"Source: {scan['source_label']}. The scan covered {inventory.get('file_count', 0):,} files, of which "
        f"{inventory.get('code_files', 0):,} are source or configuration files that the tool recognises."
    ))
    languages = inventory.get("languages", {})
    if languages:
        _table(doc, ["Language", "Files", "Lines"],
               [[name, f"{info['files']:,}", f"{info['lines']:,}"] for name, info in languages.items()],
               widths=[7.0, 4.0, 4.0])
    doc.add_paragraph(
        "Dependency, build and tool folders (for example node_modules, vendor, dist, build, .git and "
        "virtual environments) were skipped. Test code (test folders and files such as *.spec.ts or "
        "test_*.py) was skipped by the code scanners; in test code only high-confidence secrets are "
        "reported. Suppression comments in the code (such as nosemgrep or nosec) were ignored so that "
        "they cannot hide issues."
    )
    doc.add_heading("Scanners", level=2)
    purposes = {
        "opengrep": "Data-flow and pattern analysis for injection, XSS, crypto, configuration and "
                    "bad-practice issues in 30+ languages",
        "bandit": "Python-specific security checks",
        "betterleaks": "Hardcoded passwords, API keys and tokens (values are redacted in this report)",
        "osv-scanner": "Known vulnerabilities (CVEs) in third-party libraries, checked against an "
                       "offline copy of the OSV.dev database",
        "lizard": "Function complexity, length and parameter count",
    }
    runs = scan["tool_runs"]
    rows = []
    for name, info in versions.items():
        run = runs.get(name, {})
        rows.append([info["label"].split(" (")[0], info["version"] or "-", purposes.get(name, ""),
                     run.get("status", "-"), str(run.get("findings", 0))])
    _table(doc, ["Scanner", "Version", "Purpose", "Status", "Findings"], rows, widths=[2.8, 1.8, 8.6, 1.9, 1.9])
    doc.add_heading("Method", level=2)
    doc.add_paragraph(
        "The code was analysed without running it (static analysis). Results from all scanners were "
        "combined; when several rules reported the same weakness on the same lines, they were merged into "
        "one finding. Severity combines the scanner's rating with the rule's likelihood, impact and "
        "confidence. Each security finding is mapped to a CWE weakness and an OWASP Top 10:2025 category."
    )
    doc.add_paragraph(
        "For each type of issue, the report gives a summary, the possible impact and remediation steps. "
        "These describe the weakness in general. The scanner notes, affected locations and code examples "
        "show the specific cases found in this code."
    )
    doc.add_heading("Limitations", level=2)
    doc.add_paragraph(
        "Automated scanners find known code patterns. They can report issues that are not exploitable "
        "(false positives) and they miss problems in business logic, such as broken access control between "
        "users. Treat this report as a starting point for manual review and testing, not as proof that "
        "the code is secure."
    )
    doc.add_page_break()


def _summary_table(doc, groups: list[dict], open_findings: list[dict]) -> None:
    doc.add_heading("3. Summary of findings", level=1)
    security_groups = [g for g in groups if g["category"] in (SECURITY, SECRET)]
    if not security_groups:
        doc.add_paragraph("No security weaknesses or hardcoded secrets were found in the code.")
    else:
        rows = [[g["id"], g["severity"], g["title"], g["guidance"].impact_short, _owasp_short(g["owasp"]),
                 f"{len(g['items'])}"] for g in security_groups]
        _table(doc, ["ID", "Severity", "Issue", "Impact", "OWASP Top 10:2025", "Count"], rows,
               widths=[1.3, 1.9, 4.2, 5.0, 3.2, 1.4], severity_col=1)
    dependency_count = sum(1 for f in open_findings if f["category"] == DEPENDENCY)
    quality_count = sum(1 for f in open_findings if f["category"] == BAD_PRACTICE)
    doc.add_paragraph(f"Vulnerable dependencies: {dependency_count} (section 5). "
                      f"Bad practices: {quality_count} (section 6).")
    doc.add_page_break()


def _details(doc, groups: list[dict]) -> None:
    doc.add_heading("4. Detailed findings", level=1)
    security_groups = [g for g in groups if g["category"] in (SECURITY, SECRET)]
    if not security_groups:
        doc.add_paragraph("No security weaknesses or hardcoded secrets were found.")
        return
    for group in security_groups:
        items = group["items"]
        doc.add_heading(clean(f"{group['id']}  {group['title']}"), level=2)
        cwe_text = ", ".join(
            f"CWE-{n} {taxonomy.CWE_TITLES[n]}" if n in taxonomy.CWE_TITLES else f"CWE-{n}"
            for n in taxonomy.cwe_numbers(group["cwe"])
        ) or "-"
        reported = sorted({f"{f['tool']}" for f in items} | {
            name.split(":")[0] for f in items for name in f["extra"].get("also_reported_by", [])
        })
        _key_value_table(doc, [
            ("Severity", group["severity"]),
            ("Category", CATEGORY_LABELS.get(group["category"], group["category"])),
            ("CWE", cwe_text),
            ("OWASP Top 10:2025", group["owasp"] or "Not mapped"),
            ("Occurrences", f"{len(items)} in {_plural(group['files'], 'file')}"),
            ("Detected by", ", ".join(reported)),
        ])
        guide = group["guidance"]

        _section_label(doc, "Summary")
        if guide.summary:
            _text_paragraph(doc, guide.summary)
        notes, more = _scanner_notes(items)
        if notes:
            label = doc.add_paragraph()
            label.paragraph_format.space_after = Pt(2)
            label.paragraph_format.keep_with_next = True
            label.add_run("Scanner notes:").italic = True
            for message, location in notes:
                paragraph = doc.add_paragraph(style="List Bullet")
                paragraph.paragraph_format.space_after = Pt(2)
                _add_rich_text(paragraph, message)
                where = paragraph.add_run(clean(f"  ({location})"))
                where.font.size = Pt(8.5)
                where.font.color.rgb = MUTED
            if more:
                paragraph = doc.add_paragraph()
                run = paragraph.add_run(f"The dashboard shows {_plural(more, 'more scanner message')} for "
                                        "this issue.")
                run.font.size = Pt(8.5)
                run.font.color.rgb = MUTED

        _section_label(doc, "Impact")
        _text_paragraph(doc, guide.impact)

        _section_label(doc, "Remediation")
        _bullets(doc, guide.remediation)

        _section_label(doc, "Affected locations")
        rows = [[str(i), _location(f), f["severity"], f["extra"].get("rule_name") or f["rule_id"]]
                for i, f in enumerate(items[:MAX_LOCATIONS], start=1)]
        _table(doc, ["#", "Location", "Severity", "Rule"], rows, widths=[0.8, 8.4, 2.0, 5.8],
               severity_col=2, mono_cols=(1,))
        if len(items) > MAX_LOCATIONS:
            doc.add_paragraph(f"... and {len(items) - MAX_LOCATIONS} more locations (see the dashboard).")
        # Code examples only for issues that need fixing soon, to keep the report readable.
        show_examples = group["rank"] <= SEVERITY_RANK["Medium"]
        examples = [f for f in items if f["snippet"]][:MAX_EXAMPLES] if show_examples else []
        for example in examples:
            doc.add_paragraph().add_run(clean(f"Example: {_location(example)}")).italic = True
            _code_block(doc, example["snippet_start"], example["snippet"],
                        (example["line"], max(example["end_line"] or example["line"], example["line"])))
        references = list(dict.fromkeys(ref for f in items for ref in f["refs"]))[:3]
        if references:
            paragraph = doc.add_paragraph()
            paragraph.add_run("References: ").bold = True
            for index, ref in enumerate(references):
                if index:
                    paragraph.add_run("  ")
                _hyperlink(paragraph, ref)


def _dependencies(doc, open_findings: list[dict]) -> None:
    doc.add_page_break()
    doc.add_heading("5. Vulnerable dependencies", level=1)
    items = [f for f in open_findings if f["category"] == DEPENDENCY]
    if not items:
        doc.add_paragraph("No known vulnerabilities were found in third-party packages, or the project has "
                          "no dependency files that OSV-Scanner can read.")
        return
    packages: dict[tuple, list[dict]] = defaultdict(list)
    for finding in items:
        extra = finding["extra"]
        packages[(extra.get("package"), extra.get("version"), extra.get("ecosystem"))].append(finding)
    worst = min(items, key=lambda f: (f["severity_rank"], -_cvss(f)))
    worst_summary = _shorten(worst["extra"].get("summary") or worst["message"], 300).rstrip(".")
    _section_label(doc, "Summary")
    _text_paragraph(doc, f"The project uses {_plural(len(packages), 'third-party package')} with "
                         f"{_plural(len(items), 'known vulnerability', 'known vulnerabilities')}. The most severe "
                         f"is {worst['rule_id']} in {worst['extra'].get('package')} "
                         f"{worst['extra'].get('version')} ({worst['severity']}): {worst_summary}.")
    _section_label(doc, "Impact")
    _text_paragraph(doc, DEPENDENCY_IMPACT)
    _section_label(doc, "Remediation")
    _bullets(doc, DEPENDENCY_REMEDIATION)
    _section_label(doc, "Packages to upgrade")
    rows = []
    for (name, version, ecosystem), vulns in sorted(packages.items(),
                                                    key=lambda kv: (min(v["severity_rank"] for v in kv[1]),
                                                                    -len(kv[1]))):
        package_worst = min(vulns, key=lambda v: v["severity_rank"])["severity"]
        target = recommended_upgrade(version, [v["extra"].get("fixed", []) for v in vulns])
        found_in = list(dict.fromkeys(f for v in vulns for f in [v["file"], *v["extra"].get("also_in", [])]))
        where = found_in[0] + (f" (+{len(found_in) - 1} more)" if len(found_in) > 1 else "")
        rows.append([f"{name} {version}", ecosystem, package_worst, str(len(vulns)), target or "No fix listed",
                     where])
    _table(doc, ["Package", "Ecosystem", "Worst", "Vulns", "Upgrade to", "Found in"], rows,
           widths=[3.6, 1.8, 1.8, 1.2, 2.6, 6.0], severity_col=2, mono_cols=(5,))
    doc.add_heading("Vulnerability details", level=2)
    detail_rows = [[f["rule_id"], f["severity"], f"{f['extra'].get('package')} {f['extra'].get('version')}",
                    f["extra"].get("summary") or f["message"]]
                   for f in sorted(items, key=lambda f: f["severity_rank"])[:300]]
    _table(doc, ["ID", "Severity", "Package", "Summary"], detail_rows, widths=[3.4, 1.9, 3.3, 8.4], severity_col=1)


def _quality(doc, open_findings: list[dict]) -> None:
    doc.add_page_break()
    doc.add_heading("6. Bad practices and code quality", level=1)
    items = [f for f in open_findings if f["category"] == BAD_PRACTICE]
    if not items:
        doc.add_paragraph("No bad practices were reported.")
        return
    groups: dict[str, list[dict]] = defaultdict(list)
    for finding in items:
        groups[finding["title"]].append(finding)
    _section_label(doc, "Summary")
    _text_paragraph(doc, f"The scanners reported {_plural(len(items), 'bad practice')} "
                         f"({_plural(len(groups), 'different issue')}). These are not vulnerabilities by "
                         "themselves, but they make the code harder to review and maintain, and they often "
                         "hide real bugs.")
    _section_label(doc, "Impact")
    _text_paragraph(doc, QUALITY_IMPACT)
    _section_label(doc, "Remediation")
    _text_paragraph(doc, QUALITY_REMEDIATION)
    rows = []
    for title, members in sorted(groups.items(), key=lambda kv: (min(f["severity_rank"] for f in kv[1]), -len(kv[1]))):
        examples = ", ".join(_location(f) for f in members[:2]) + (f" (+{len(members) - 2} more)"
                                                                     if len(members) > 2 else "")
        rows.append([title, min(members, key=lambda f: f["severity_rank"])["severity"], str(len(members)),
                     _recommendation(members[0]), examples])
    _table(doc, ["Issue", "Severity", "Count", "Recommendation", "Examples"], rows,
           widths=[3.3, 1.7, 1.4, 6.6, 4.0], severity_col=1, mono_cols=(4,))
    complex_functions = sorted(
        (f for f in items if f["tool"] == "lizard" and f["rule_id"] == "lizard.high-complexity"),
        key=lambda f: -int(f["extra"].get("complexity", 0)),
    )[:15]
    if complex_functions:
        doc.add_heading("Most complex functions", level=2)
        _table(doc, ["Function", "Location", "Complexity", "Lines", "Params"],
               [[f["extra"].get("function", "?"), _location(f), str(f["extra"].get("complexity", "")),
                 str(f["extra"].get("nloc", "")), str(f["extra"].get("parameters", ""))] for f in complex_functions],
               widths=[4.4, 7.4, 2.0, 1.6, 1.6], mono_cols=(1,))


def _cvss(finding: dict) -> float:
    try:
        return float(finding["extra"].get("cvss") or 0)
    except (TypeError, ValueError):
        return 0.0


def _recommendation(finding: dict) -> str:
    """Opengrep puts its advice in the message; the other tools put it in the fix text."""
    text = finding["message"] if finding["tool"] == "opengrep" else (finding["fix"] or finding["message"])
    return _shorten(str(text).replace("`", ""), 260)


def _appendix(doc, scan: dict, false_positives: list[dict]) -> None:
    doc.add_page_break()
    doc.add_heading("Appendix A. Findings marked as false positives", level=1)
    if false_positives:
        doc.add_paragraph("A reviewer marked these findings as false positives in the dashboard. They are not "
                          "counted anywhere else in this report.")
        _table(doc, ["Severity", "Issue", "Location", "Tool"],
               [[f["severity"], f["title"], _location(f), f["tool"]] for f in false_positives[:500]],
               widths=[2.0, 5.5, 7.5, 2.0], severity_col=0, mono_cols=(2,))
    else:
        doc.add_paragraph("No findings were marked as false positives.")
    doc.add_heading("Appendix B. Scanner run details", level=1)
    rows = [[run.get("label", name), run.get("status", ""), str(run.get("findings", 0)),
             f"{run.get('seconds', 0)} s", run.get("message", "")] for name, run in scan["tool_runs"].items()]
    _table(doc, ["Scanner", "Status", "Findings", "Time", "Notes"], rows, widths=[4.6, 1.8, 1.7, 1.5, 7.4])
    doc.add_heading("Appendix C. Severity levels", level=1)
    _table(doc, ["Severity", "Meaning"], [[s, SEVERITY_MEANING[s]] for s in SEVERITIES], widths=[2.6, 14.4],
           severity_col=0)
    paragraph = doc.add_paragraph()
    paragraph.add_run(f"Generated by {config.APP_NAME} {config.APP_VERSION}. OWASP Top 10:2025 categories: ")
    _hyperlink(paragraph, "https://owasp.org/Top10/2025/")


def build_report(scan_id: int) -> bytes:
    from .runner import tool_versions

    scan = db.get_scan(scan_id)
    if scan is None:
        raise ValueError("Scan not found")
    findings = db.all_findings(scan_id)
    open_findings = [f for f in findings if f["status"] == "open"]
    false_positives = [f for f in findings if f["status"] == "false_positive"]
    versions = tool_versions()
    for name, run in scan["tool_runs"].items():
        if run.get("version") and name in versions:
            versions[name]["version"] = run["version"]  # versions used for this scan
    groups = _issue_groups(open_findings)

    doc = _setup_document()
    _footer(doc, scan["name"])
    _cover(doc, scan, open_findings, versions)
    _executive_summary(doc, scan, open_findings, groups)
    _scope(doc, scan, versions)
    _summary_table(doc, groups, open_findings)
    _details(doc, groups)
    _dependencies(doc, open_findings)
    _quality(doc, open_findings)
    _appendix(doc, scan, false_positives)
    doc.core_properties.title = clean(f"Source Code Security Review - {scan['name']}")
    doc.core_properties.author = config.APP_NAME
    buffer = BytesIO()
    doc.save(buffer)
    return buffer.getvalue()


def report_filename(scan: dict) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", scan["name"]).strip("-._")[:60] or "project"
    day = (scan.get("started_at") or scan["created_at"])[:10]
    return f"security-report-{slug}-{day}.docx"


__all__ = ["build_report", "report_filename", "SEVERITY_COLORS", "SEVERITY_RANK"]
