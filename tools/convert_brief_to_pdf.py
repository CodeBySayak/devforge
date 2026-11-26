import subprocess
import os
import re
import shutil

with open('docs/two-page-brief.md') as f:
    md_text = f.read()

parts = md_text.split('<div style="page-break-before: always;"></div>')
p1 = parts[0]
p2 = parts[1] if len(parts) > 1 else ''

def render_md(txt):
    lines = txt.splitlines()
    in_table = False
    out = []
    in_code = False
    code_lines = []
    
    for l in lines:
        if l.strip().startswith('```'):
            if in_code:
                out.append('<pre><code>' + '\n'.join(code_lines) + '</code></pre>')
                code_lines = []
                in_code = False
            else:
                in_code = True
            continue
        if in_code:
            code_lines.append(l.replace('&','&amp;').replace('<','&lt;').replace('>','&gt;'))
            continue

        if '|' in l and '-|-' in l:
            continue
        if l.strip().startswith('|') and l.strip().endswith('|'):
            if not in_table:
                in_table = True
                out.append('<table>')
            row = [c.strip() for c in l.strip()[1:-1].split('|')]
            tag = 'th' if not out[-1].endswith('</td></tr>') and not out[-1].endswith('</th></tr>') else 'td'
            out.append('<tr>' + ''.join(f'<{tag}>{c}</{tag}>' for c in row) + '</tr>')
            continue
        else:
            if in_table:
                out.append('</table>')
                in_table = False

        if l.startswith('# '): out.append(f'<h1>{l[2:]}</h1>')
        elif l.startswith('## '): out.append(f'<h2>{l[3:]}</h2>')
        elif l.startswith('### '): out.append(f'<h3>{l[4:]}</h3>')
        elif l.startswith('---'): out.append('<hr>')
        elif l.startswith('- '): out.append(f'<ul><li>{l[2:]}</li></ul>')
        elif l.strip():
            line = l
            line = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', line)
            line = re.sub(r'`(.+?)`', r'<code>\1</code>', line)
            out.append(f'<p>{line}</p>')
    if in_table:
        out.append('</table>')
    if in_code:
        out.append('<pre><code>' + '\n'.join(code_lines) + '</code></pre>')
    return '\n'.join(out)

html_content = f'''<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  @page {{
    size: letter;
    margin: 0.4in 0.45in 0.4in 0.45in;
  }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 8.5pt;
    line-height: 1.25;
    color: #111;
    margin: 0;
    padding: 0;
  }}
  h1 {{ font-size: 13pt; margin: 0 0 3px 0; border-bottom: 1.5px solid #2d3748; padding-bottom: 1px; color: #1a202c; }}
  h2 {{ font-size: 10.5pt; margin: 5px 0 2px 0; color: #1a365d; border-bottom: 1px solid #cbd5e0; padding-bottom: 1px; }}
  h3 {{ font-size: 9pt; margin: 4px 0 2px 0; color: #2b6cb0; }}
  p {{ margin: 2px 0 3px 0; }}
  hr {{ border: 0; border-top: 1px solid #e2e8f0; margin: 3px 0; }}
  pre {{
    background: #f7fafc;
    border: 1px solid #e2e8f0;
    border-radius: 3px;
    padding: 3px 4px;
    font-family: 'SFMono-Regular', Consolas, Menlo, monospace;
    font-size: 7pt;
    line-height: 1.1;
    margin: 2px 0;
  }}
  code {{
    font-family: monospace;
    font-size: 7.8pt;
    background: #edf2f7;
    padding: 1px 2px;
    border-radius: 2px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    margin: 2px 0;
    font-size: 7.8pt;
  }}
  th, td {{
    border: 1px solid #cbd5e0;
    padding: 1.5px 3.5px;
    text-align: left;
  }}
  th {{ background: #edf2f7; font-weight: 600; }}
  ul {{ margin: 2px 0 2px 14px; padding: 0; }}
  li {{ margin-bottom: 1px; }}
  .page-break {{ page-break-before: always; }}
</style>
</head>
<body>
{render_md(p1)}
<div class="page-break"></div>
{render_md(p2)}
</body>
</html>
'''

with open('docs/two-page-brief.html', 'w') as f:
    f.write(html_content)

chrome = os.environ.get('CHROME_BIN') or shutil.which('google-chrome') or shutil.which('chromium') or '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
if os.path.exists(chrome):
    subprocess.run([
        chrome, '--headless=new', '--disable-gpu', '--no-sandbox',
        '--print-to-pdf=docs/two-page-brief.pdf',
        '--no-pdf-header-footer',
        'file://' + os.path.abspath('docs/two-page-brief.html')
    ], check=True)
else:
    try:
        from weasyprint import HTML
    except ImportError as exc:
        raise SystemExit('Install Chromium or WeasyPrint to generate the project brief PDF') from exc
    HTML(filename='docs/two-page-brief.html').write_pdf('docs/two-page-brief.pdf')

# Use a PDF-aware page counter. Raw-byte regex scans can report zero when
# the PDF writer compresses object streams even though the document has pages.
pages = None
pdfinfo = shutil.which('pdfinfo')
if pdfinfo:
    result = subprocess.run([pdfinfo, 'docs/two-page-brief.pdf'], capture_output=True, text=True, check=True)
    match = re.search(r'^Pages:\s+(\d+)\s*$', result.stdout, flags=re.MULTILINE)
    if match:
        pages = int(match.group(1))
if pages is None:
    try:
        from pypdf import PdfReader
        pages = len(PdfReader('docs/two-page-brief.pdf').pages)
    except ImportError:
        # Best-effort fallback; compressed object streams may not be countable.
        with open('docs/two-page-brief.pdf', 'rb') as f:
            pdf_data = f.read()
        pages = len(re.findall(rb'/Type\s*/Page\b', pdf_data))
if pages != 2:
    raise SystemExit(f'Expected a strict 2-page brief; found {pages} pages')
print(f'Generated docs/two-page-brief.pdf successfully! Verified page count: {pages}')
