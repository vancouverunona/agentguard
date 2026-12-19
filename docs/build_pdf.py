"""Build docs/report.pdf from docs/report.md (needs: pip install markdown; Google Chrome).

  .venv/bin/python docs/build_pdf.py
"""
import pathlib, subprocess, markdown

DOCS = pathlib.Path(__file__).resolve().parent
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
CSS = """
@page { size: A4; margin: 20mm 18mm 20mm 18mm; }
body { font-family: "Times New Roman", Times, serif; font-size: 11.5pt; line-height: 1.4; color: #111; }
h1 { font-size: 19pt; margin: 0 0 6pt; line-height: 1.2; }
h2 { font-size: 14pt; margin: 18pt 0 6pt; border-bottom: 1px solid #bbb; padding-bottom: 2pt; break-after: avoid; }
h3 { font-size: 12pt; margin: 12pt 0 4pt; break-after: avoid; }
p { margin: 0 0 7pt; text-align: justify; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt; font-size: 9.5pt; break-inside: avoid; }
th, td { border: 1px solid #999; padding: 3pt 5pt; vertical-align: top; text-align: left; }
th { background: #eee; }
td:first-child { white-space: nowrap; }
code { font-family: Menlo, monospace; font-size: 8.8pt; }
img[alt="Detection"] { max-width: 70%; }
img { max-width: 100%; display: block; margin: 8pt auto 2pt; break-inside: avoid; }
blockquote { margin: 0; color: #555; }
hr { display: none; }
.title-page { height: 245mm; display: flex; flex-direction: column; justify-content: center;
  text-align: center; break-after: page; }
.title-page h1 { font-size: 24pt; margin-bottom: 24pt; }
.title-page p { text-align: center; font-size: 12.5pt; line-height: 1.8; }
.title-page blockquote { margin-top: 40pt; font-size: 10.5pt; }
li { margin-bottom: 2pt; }
"""

def main():
    md = (DOCS / "report.md").read_text(encoding="utf-8")
    head, rest = md.split("\n---\n", 1)          # header block → title page
    title = markdown.markdown(head, extensions=["tables", "sane_lists"])
    body = markdown.markdown(rest, extensions=["tables", "sane_lists"])
    body = f"<section class='title-page'>{title}</section>" + body
    html = f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{CSS}</style></head><body>{body}</body></html>"
    src = DOCS / "_report.html"
    src.write_text(html, encoding="utf-8")
    out = DOCS / "report.pdf"
    subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={out}", src.as_uri()], check=True, capture_output=True)
    src.unlink()
    print("wrote", out)

if __name__ == "__main__":
    main()
