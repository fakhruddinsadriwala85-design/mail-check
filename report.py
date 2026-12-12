"""report.py: writes the email security audit as one HTML page. Open it in a browser and print it to PDF.

Everything that comes from an email (subjects, names, links) is escaped with html.escape(), so an email
cannot add its own HTML or scripts to the report. This file is done.
"""
from __future__ import annotations

from datetime import datetime
from html import escape
from pathlib import Path

STYLE = """
@page { size: A4; margin: 14mm 13mm; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif; color: #1f1d33;
       font-size: 10pt; line-height: 1.45; margin: 0 auto; max-width: 860px; padding: 28px 24px; }
h1 { font-size: 21pt; margin: 0 0 2px; letter-spacing: -0.01em; }
h2 { font-size: 13pt; margin: 22px 0 6px; border-bottom: 2px solid #4b3fd6; padding-bottom: 3px; }
h3 { font-size: 11pt; margin: 0 0 8px; display: flex; justify-content: space-between; gap: 12px; }
p { margin: 0 0 8px; }
.meta { color: #5d5a75; margin-bottom: 14px; }
table { border-collapse: collapse; width: 100%; margin: 4px 0 10px; }
th, td { text-align: left; padding: 4px 7px; border-bottom: 1px solid #e4e2ef; vertical-align: top; }
th { background: #f2f1fa; font-weight: 600; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.file { white-space: nowrap; }
h2.new-page { break-before: page; page-break-before: always; }
.level { display: inline-block; padding: 0 8px; border-radius: 9px; font-weight: 600; white-space: nowrap; }
.low { background: #e3f4e8; color: #17603a; }
.medium { background: #fff2cc; color: #6e5200; }
.high { background: #ffe3d1; color: #8f3400; }
.very-high { background: #fbdde2; color: #911126; }
section.email { border: 1px solid #e4e2ef; border-radius: 8px; padding: 10px 14px 4px; margin: 12px 0;
                break-inside: avoid; page-break-inside: avoid; }
table.facts th { width: 22%; background: none; font-weight: 600; color: #4a4766; }
code { font-family: Consolas, "DejaVu Sans Mono", monospace; font-size: 9pt; word-break: break-all; }
.notes { background: #f7f6fc; border-left: 4px solid #4b3fd6; padding: 8px 12px; }
footer { color: #6d6a85; font-size: 8.5pt; margin-top: 18px; border-top: 1px solid #e4e2ef; padding-top: 6px; }
"""


def _level(level: str, score: int | None = None) -> str:
    css = level.lower().replace(' ', '-')
    shown = f'{level} &middot; {score}' if score is not None else level
    return f'<span class="level {css}">{shown}</span>'


def _row(*cells: str, nums: tuple[int, ...] = ()) -> str:
    return '<tr>' + ''.join(f'<td class="num">{c}</td>' if i in nums else f'<td>{c}</td>'
                            for i, c in enumerate(cells)) + '</tr>'


def _email(a) -> str:
    s = a.sender
    sent_from = escape(f'{s.name} <{s.address}>' if s.name else s.address)
    checks = ', '.join(f'{m.upper()} {escape(a.auth.get(m, "none"))}' for m in ('spf', 'dkim', 'dmarc'))
    links = '<br>'.join(f'{escape(l.text[:60])} &rarr; <code>{escape(l.href)}</code>' for l in a.links) or 'none'
    facts = [('Subject', escape(a.subject) or '(none)'), ('From', sent_from),
             ('Reply-To', escape(s.reply_domain) or '-'), ('Bounces to', escape(s.return_domain) or '-'),
             ('SPF, DKIM, DMARC', checks), ('Route', '<br>'.join(escape(h) for h in a.route) or '-'),
             ('Links', links), ('Attachments', escape(', '.join(a.attachments)) or 'none')]
    rows = ''.join(f'<tr><th>{k}</th><td>{v}</td></tr>' for k, v in facts)
    if a.findings:
        signs = ''.join(_row(f'+{f.points}', escape(f.message), escape(f.evidence)) for f in a.findings)
        signs = f'<table><tr><th>Points</th><th>Sign</th><th>Evidence</th></tr>{signs}</table>'
    else:
        signs = '<p>No signs of phishing found.</p>'
    total = sum(f.points for f in {f.sign: f for f in a.findings}.values())
    note = f' The signs add up to {total}; the score stops at 100.' if total > 100 else ''
    return (f'<section class="email"><h3><span>{escape(a.file)}</span>{_level(a.level, a.score)}</h3>'
            f'<table class="facts">{rows}</table>{signs}<p class="meta">{note}</p></section>')


def write_report(path: Path, analyses: list, source: str, notes: str = '') -> None:
    """Write the audit of every analysed email to path (UTF-8 HTML)."""
    when = datetime.now().astimezone()
    order = sorted(analyses, key=lambda a: (-a.score, a.file))
    counts = {name: sum(a.level == name for a in analyses) for name in ('Low', 'Medium', 'High', 'Very high')}
    summary = ', '.join(f'{n} {name}' for name, n in counts.items())
    rows = ''.join(_row(_level(a.level), str(a.score), f'<span class="file">{escape(Path(a.file).stem)}</span>',
                        escape(a.sender.address), escape(a.subject), nums=(1,)) for a in order)
    paragraphs = [p.strip() for p in notes.split('\n\n') if p.strip()]
    notes_html = ''.join(f'<p>{escape(" ".join(p.split()))}</p>' for p in paragraphs)
    notes_html = (f'<h2>Analyst\'s notes</h2><div class="notes">{notes_html}</div>' if notes_html else '')
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Email security audit</title><style>{STYLE}</style></head>
<body>
<h1>Email security audit</h1>
<p class="meta">{len(analyses)} emails from {escape(source)}, checked by Mail Check on
{when.strftime('%d %B %Y at %H:%M')} (UTC{when.strftime('%z')[:3]}:{when.strftime('%z')[3:]}).</p>
<h2>Summary</h2>
<p>{summary}. Low is 0 to 19 points, Medium 20 to 49, High 50 to 79, Very high 80 or more.</p>
<table><tr><th>Risk</th><th class="num">Score</th><th>Email</th><th>From</th><th>Subject</th></tr>{rows}</table>
{notes_html}
<h2 class="new-page">Each email</h2>
{''.join(_email(a) for a in order)}
<footer>Mail Check reads email files only: it never opens a link or an attachment. A score is a guide for a
person to check, not a verdict.</footer>
</body></html>
"""
    Path(path).write_text(html, encoding='utf-8')
