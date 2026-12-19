"""Build docs/report.docx from docs/report.md (needs: pip install python-docx).

  .venv/bin/python docs/build_docx.py
"""
import pathlib, re
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

DOCS = pathlib.Path(__file__).resolve().parent
FONT, MONO = "Times New Roman", "Courier New"


def add_runs(par, text, size=None, italic=False):
    """Inline markdown: **bold**, *italic*, `code`."""
    for tok in re.split(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)", text):
        if not tok:
            continue
        if tok.startswith("**"):
            r = par.add_run(tok[2:-2]); r.bold = True
        elif tok.startswith("`"):
            r = par.add_run(tok[1:-1]); r.font.name = MONO; r.font.size = Pt((size or 11.5) - 1.5)
            continue
        elif tok.startswith("*"):
            r = par.add_run(tok[1:-1]); r.italic = True
        else:
            r = par.add_run(tok)
        if italic:
            r.italic = True
        if size:
            r.font.size = Pt(size)


def shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd"); shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def add_table(doc, rows):
    cells = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows]
    header, body = cells[0], [r for r in cells[2:]]
    t = doc.add_table(rows=1 + len(body), cols=len(header))
    t.style = "Table Grid"; t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate([header] + body):
        for j, val in enumerate(row):
            c = t.cell(i, j); c.text = ""
            p = c.paragraphs[0]; p.paragraph_format.space_after = Pt(0)
            add_runs(p, val, size=9.5)
            if i == 0:
                for r in p.runs: r.bold = True
                shade(c, "EEEEEE")
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def main():
    md = (DOCS / "report.md").read_text(encoding="utf-8")
    head, body = md.split("\n---\n", 1)
    doc = Document()
    sec = doc.sections[0]
    sec.page_height, sec.page_width = Cm(29.7), Cm(21.0)
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(sec, side, Cm(2.0))
    st = doc.styles["Normal"]; st.font.name = FONT; st.font.size = Pt(11.5)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
    st.paragraph_format.space_after = Pt(6); st.paragraph_format.line_spacing = 1.15
    for name, size, before in (("Heading 1", 14, 16), ("Heading 2", 12, 10), ("Title", 22, 0)):
        h = doc.styles[name]; h.font.name = FONT; h.font.size = Pt(size); h.font.bold = True
        h.font.color.rgb = RGBColor(0x11, 0x11, 0x11)
        h.element.rPr.rFonts.set(qn("w:asciiTheme"), "") if False else None
        rf = h.element.rPr.find(qn("w:rFonts"))
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            if rf is not None and rf.get(qn(a)) is not None:
                del rf.attrib[qn(a)]
        h.paragraph_format.space_before = Pt(before); h.paragraph_format.space_after = Pt(6)
        h.paragraph_format.keep_with_next = True
        pPr = h.element.find(qn("w:pPr"))
        if pPr is not None and pPr.find(qn("w:pBdr")) is not None:
            pPr.remove(pPr.find(qn("w:pBdr")))

    # title page
    for _ in range(8):
        doc.add_paragraph()
    for block in [b for b in head.strip().split("\n\n") if b.strip()]:
        raw = block.split("\n"); lines = []
        for l in raw:   # "  " at line end = hard break; otherwise a soft wrap
            if lines and not lines[-1].endswith("  "):
                lines[-1] = lines[-1] + " " + l.strip()
            else:
                lines.append(l)
        lines = [l.rstrip() for l in lines]
        if lines[0].startswith("# "):
            p = doc.add_paragraph(style="Title"); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_runs(p, lines[0][2:]); p.paragraph_format.space_after = Pt(24)
            continue
        p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for k, l in enumerate(lines):
            if k:
                p.add_run().add_break()
            add_runs(p, l.strip(), size=12.5)
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)

    lines = body.split("\n"); i = 0
    while i < len(lines):
        l = lines[i]
        if not l.strip():
            i += 1; continue
        if l.startswith("## "):
            doc.add_heading(l[3:], level=1); i += 1; continue
        if l.startswith("### "):
            doc.add_heading(l[4:], level=2); i += 1; continue
        if l.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i]); i += 1
            add_table(doc, rows); continue
        m = re.match(r"!\[(.*?)\]\((.*?)\)", l)
        if m:
            p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            width = Cm(12) if m.group(1) == "Detection" else Cm(17)
            p.add_run().add_picture(str((DOCS / m.group(2)).resolve()), width=width)
            i += 1; continue
        if re.match(r"(- |\d+\. )", l):
            numbered = bool(re.match(r"\d+\. ", l))
            while i < len(lines) and re.match(r"(- |\d+\. )", lines[i]):
                item = re.sub(r"^(- |\d+\. )", "", lines[i]); i += 1
                while i < len(lines) and lines[i].startswith("   "):
                    item += " " + lines[i].strip(); i += 1
                p = doc.add_paragraph(style="List Number" if numbered else "List Bullet")
                add_runs(p, item)
            continue
        para = []
        while i < len(lines) and lines[i].strip() and not re.match(r"(#|\||!\[|- |\d+\. )", lines[i]):
            para.append(lines[i].strip()); i += 1
        p = doc.add_paragraph(); p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        add_runs(p, " ".join(para))
    out = DOCS / "report.docx"
    doc.save(out)
    print("wrote", out)


if __name__ == "__main__":
    main()
