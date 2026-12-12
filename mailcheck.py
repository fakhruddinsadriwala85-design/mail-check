"""mailcheck.py: Mail Check on the command line.

    python mailcheck.py data/inbox                          rates every email in a folder
    python mailcheck.py data/inbox/phish-parcel-fee.eml     shows everything about one email
    python mailcheck.py data/inbox --report report.html --notes notes.txt
                                                            also writes the audit report: open it in a
                                                            browser and print it to PDF

It reads email files only: it never opens a link or an attachment.
This file is done: your work is in analyzer.py.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from analyzer import LEVELS, analyse
from report import write_report


def safe(text: str, size: int = 0) -> str:
    """Text from an email, safe to print: characters that could control the terminal become '?'. With size,
    longer text is cut to size characters, ending in '...'."""
    text = ''.join(ch if ch.isprintable() else '?' for ch in str(text))
    return text[:size - 3] + '...' if size and len(text) > size else text


def show_table(analyses: list, source: str):
    print(f'Mail Check: {len(analyses)} emails in {source}\n')
    print(f'{"RISK":<10}{"SCORE":>5}  {"EMAIL":<27}FROM')
    for a in sorted(analyses, key=lambda a: (-a.score, a.file)):
        print(f'{a.level:<10}{a.score:>5}  {safe(Path(a.file).stem, 26):<27}{safe(a.sender.domain, 40)}')
    counts = [f'{sum(a.level == name for a in analyses)} {name}' for _, name in reversed(LEVELS)]
    print('\n' + ', '.join(counts))


def show_one(a):
    s = a.sender
    total = sum(f.points for f in {f.sign: f for f in a.findings}.values())
    extra = f' (the signs add up to {total})' if total > a.score else ''
    print(a.file)
    print(f'Risk:      {a.level}, {a.score} of 100{extra}')
    print(f'Subject:   {safe(a.subject)}')
    print(f'From:      {safe(f"{s.name} <{s.address}>" if s.name else s.address)}')
    print(f'Reply-To:  {safe(s.reply_domain) or "-"}')
    print(f'Bounces:   {safe(s.return_domain) or "-"}')
    print('Checks:    ' + ', '.join(f'{m.upper()} {safe(a.auth.get(m, "none"))}' for m in ('spf', 'dkim', 'dmarc')))
    for i, hop in enumerate(a.route):
        print(f'{"Route:" if i == 0 else "":<11}{safe(hop)}')
    for i, link in enumerate(a.links[:5]):
        print(f'{"Links:" if i == 0 else "":<11}{safe(link.text, 26)} -> {safe(link.href, 50)}')
    if len(a.links) > 5:
        print(f'{"":<11}and {len(a.links) - 5} more')
    if a.attachments:
        print(f'Attached:  {safe(", ".join(a.attachments))}')
    print('Signs:' if a.findings else 'Signs:     none found')
    for f in a.findings:
        print(f'  +{f.points:<3} {safe(f.message)}')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Rate emails (.eml files) for signs of phishing.')
    parser.add_argument('path', type=Path, help='an .eml file, or a folder of them')
    parser.add_argument('--report', type=Path, help='also write the audit report to this HTML file')
    parser.add_argument('--notes', type=Path, help='a text file of your own notes, added to the report')
    args = parser.parse_args(argv)
    paths = sorted(args.path.glob('*.eml')) if args.path.is_dir() else [args.path]
    if not paths or not paths[0].exists():
        print(f'No .eml files found at {args.path}')
        return 2
    analyses = [analyse(p) for p in paths]
    if args.path.is_dir():
        show_table(analyses, args.path.as_posix())
    else:
        show_one(analyses[0])
    if args.report:
        notes = args.notes.read_text(encoding='utf-8') if args.notes else ''
        write_report(args.report, analyses, args.path.as_posix(), notes)
        print(f'\nReport saved to {args.report}: open it in a browser and print it to PDF.')
    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):          # so letters such as the rupee sign print in every terminal
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())
