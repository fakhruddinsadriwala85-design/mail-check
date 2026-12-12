"""check.py: checks your code the way a reviewer would.

    python check.py

Each line says PASS or FAIL, and a FAIL line says what came back instead. It loads your files fresh every
time, so run it after each TODO. Checks that write files work in a temporary copy of the practice data,
so your own files stay as they are. You do not need to change this file.
"""
from __future__ import annotations

import builtins
import contextlib
import getpass
import importlib
import io
import os
import re
import shutil
import sys
import tempfile
import threading
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True          # no __pycache__ folders from the checks
OUT = sys.stdout                         # the terminal: your code's own prints are hidden during a check
LIMIT = 30                               # seconds one check may take
CHECKS: list[tuple[str, object]] = []
results: list[bool] = []


def no_typing(*args, **kwargs):
    raise EOFError('check.py cannot type into input() or getpass(): call them only inside main()')


builtins.input = no_typing
getpass.getpass = no_typing


class Skip(Exception):
    pass


class TooSlow(Exception):
    """A check ran past LIMIT (not Python's TimeoutError, which your own code may raise)."""


def check(name: str):
    """Register a check. Checks run in the order they are written."""
    def register(fn):
        CHECKS.append((name, fn))
        return fn
    return register


def expect(condition, message: str):
    if not condition:
        raise AssertionError(message)


def needs(value, what: str):
    if value is None:
        raise Skip(f'skipped: {what} did not work, so this cannot be tested yet')
    return value


def load(name: str):
    """Import one of your files fresh, so every check sees your latest code."""
    for loaded in [m for m in sys.modules if m == name or m.startswith(name + '.')]:
        del sys.modules[loaded]
    importlib.invalidate_caches()
    return importlib.import_module(name)


def workdir() -> Path:
    """A fresh temporary folder with a copy of data/, for checks that write files."""
    folder = Path(tempfile.mkdtemp(prefix='check-'))
    if (HERE / 'data').is_dir():
        shutil.copytree(HERE / 'data', folder / 'data')
    return folder


def short(value, size: int = 70) -> str:
    text = repr(value)
    return text if len(text) <= size else text[:size - 3] + '...'


def not_installed(err: BaseException) -> bool:
    """True when err is a missing package that requirements.txt lists (so pip install is the fix)."""
    path = HERE / 'requirements.txt'
    if not isinstance(err, ModuleNotFoundError) or not err.name or not path.exists():
        return False
    listed = {re.split(r'[<>=!~;\[\s]', line.strip(), maxsplit=1)[0].lower().replace('-', '_')
              for line in path.read_text(encoding='utf-8').splitlines() if line.strip() and line[0] != '#'}
    return err.name.split('.')[0].lower() in listed


def explain(err: BaseException) -> str:
    if isinstance(err, NotImplementedError):
        return f'not written yet: {err}' if str(err) else 'not written yet'
    if isinstance(err, (AssertionError, Skip, TooSlow)):
        return str(err)
    if not_installed(err):
        return f'{err}: turn on .venv, then run pip install -r requirements.txt'
    if isinstance(err, SyntaxError) and err.filename:
        return f'SyntaxError: {err.msg} ({Path(err.filename).name}, line {err.lineno})'
    frames = [f for f in traceback.extract_tb(err.__traceback__)
              if Path(f.filename).resolve().parent == HERE and Path(f.filename).name != 'check.py']
    where = f' ({Path(frames[-1].filename).name}, line {frames[-1].lineno})' if frames else ''
    return f'{type(err).__name__}: {err}{where}'


def run_one(fn) -> BaseException | None:
    """Run one check with a time limit."""
    outcome: list[BaseException | None] = []

    def target():
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
            outcome.append(None)
        except BaseException as err:  # noqa: BLE001  (a check reports every kind of error)
            outcome.append(err)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(LIMIT)
    if worker.is_alive():
        return TooSlow(f'still running after {LIMIT} seconds: look for a loop that never ends')
    return outcome[0]


def say(text: str = ''):
    OUT.write(text + '\n')


# ---------------------------------------------------------------- the checks for this task
# The checks for Task 3: Mail Check. They read the practice emails in data/inbox and a few small emails made
# here. Nothing is sent, no link is opened and no network is used.
import contextlib
import io
from email import policy
from email.parser import BytesParser

INBOX = HERE / 'data' / 'inbox'
FAKE_KESTREL = ('k' + chr(0x435) + 'strelbank').encode('idna').decode() + '.example'   # with a Cyrillic e


def a():
    return load('analyzer')


def mail(m, name):
    return m.read_email(INBOX / f'{name}.eml')


def email_from(text):
    """A small email made from header lines, a blank line and the text."""
    return BytesParser(policy=policy.default).parsebytes(text.encode('utf-8'))


def signs(findings):
    return sorted(f.sign for f in findings)


@check('The practice emails open, with their route, links and attachments (done for you)')
def _():
    m = a()
    expect(len(list(INBOX.glob('*.eml'))) == 10, 'data/inbox should hold the 10 practice emails')
    msg = mail(m, 'phish-parcel-fee')
    got = m.route(msg)
    expect(got == ['bulkmailer.test [198.51.100.99] -> mx.inbox.example'], f'route() changed: {short(got)}')
    got = [(link.text, link.href) for link in m.links(msg)]
    expect(got == [('Pay now', 'http://203.0.113.45/parcelo/pay')], f'links() changed: {short(got)}')
    got = m.attachments(mail(m, 'phish-invoice-attachment'))
    expect(got == ['INV-20481.pdf.html'], f'attachments() changed: {short(got)}')


@check('registered_domain(), shown_host(), skeleton() and edit_distance() (done for you)')
def _():
    m = a()
    for host, want in [('mail.kestrelbank.example', 'kestrelbank.example'),
                       ('portal.kestrelbank.co.in', 'kestrelbank.co.in'), ('203.0.113.45', '203.0.113.45')]:
        expect(m.registered_domain(host) == want, f'registered_domain({host!r}) should be {want!r}')
    expect(m.shown_host('Pay now') == '' and m.shown_host('See www.parcelo.example/track.') == 'www.parcelo.example',
           'shown_host() changed')
    expect(m.skeleton('kestre1bank') == 'kestrelbank' and m.skeleton('pa' + chr(0x441) + 'k') == 'pack',
           'skeleton() changed')
    expect(m.edit_distance('kestrelbank', 'kestre1bank') == 1 and m.edit_distance('vault', 'vault') == 0,
           'edit_distance() changed')


@check('sender(): the name, the address and its domain, and where replies and bounces go')
def _():
    m = a()
    fields = ('name', 'address', 'domain', 'reply_domain', 'return_domain')
    for name, want in [('phish-kestrel-suspended', ('Kestrel Bank Security', 'security@kestre1bank.example',
                                                    'kestre1bank.example', 'freemail.test', 'kestre1bank.example')),
                       ('legit-kestrel-statement', ('Kestrel Bank', 'statements@kestrelbank.example',
                                                    'kestrelbank.example', '', 'mail.kestrelbank.example')),
                       ('phish-principal-giftcards', ('Dr Anita Rao, Principal', 'anita.rao.principal@freemail.test',
                                                      'freemail.test', 'freemail.test', 'freemail.test'))]:
        s = m.sender(mail(m, name))
        for field, value in zip(fields, want):
            got = getattr(s, field)
            expect(got == value, f'{name}.eml: {field} should be {value!r}, got {short(got)}')


@check("sender(): addresses in lower case, and '' for whatever is missing")
def _():
    m = a()
    s = m.sender(email_from('From: Asha.Iyer@Inbox.EXAMPLE\nSubject: Hello\n\nHi\n'))
    for field, value in [('name', ''), ('address', 'asha.iyer@inbox.example'), ('domain', 'inbox.example'),
                         ('reply_domain', ''), ('return_domain', '')]:
        got = getattr(s, field)
        expect(got == value, f'From: Asha.Iyer@Inbox.EXAMPLE, with no name, Reply-To or Return-Path: {field} '
                             f'should be {value!r}, got {short(got)}')
    s = m.sender(email_from('From: "Help Desk" <help@university.example>\nReply-To: Desk <Desk@Helpers.Example>\n'
                            'Return-Path: <Bounce@Lists.University.Example>\n\nHi\n'))
    got = (s.reply_domain, s.return_domain)
    expect(got == ('helpers.example', 'lists.university.example'),
           f"expected Reply-To and Return-Path domains ('helpers.example', 'lists.university.example'), got {short(got)}")


@check("auth_results(): SPF, DKIM and DMARC from your own server's header")
def _():
    m = a()
    for name, results in [('legit-kestrel-statement', ('pass', 'pass', 'pass')),
                          ('phish-parcel-fee', ('softfail', 'pass', 'none')),
                          ('phish-storage-full', ('pass', 'fail', 'fail')),
                          ('phish-invoice-attachment', ('none', 'none', 'none'))]:
        want = dict(zip(('spf', 'dkim', 'dmarc'), results))
        got = m.auth_results(mail(m, name))
        expect(got == want, f'{name}.eml: expected {want}, got {short(got, 100)}')


@check("auth_results(): a header the sender added is ignored; a missing check is 'none'")
def _():
    m = a()
    msg = mail(m, 'phish-kestrel-suspended')
    got = m.auth_results(msg)
    expect(got == {'spf': 'fail', 'dkim': 'none', 'dmarc': 'fail'},
           'this email also carries a forged header from mx.kestrelbank.example that says pass: only '
           f'mx.inbox.example counts, so expected spf fail, dkim none, dmarc fail, got {short(got, 90)}')
    got = m.auth_results(msg, 'mx.kestrelbank.example')
    expect(got == {'spf': 'pass', 'dkim': 'pass', 'dmarc': 'pass'},
           f'auth_results(msg, trusted) should read the header of the server named in trusted, got {short(got, 90)}')
    msg = email_from('Authentication-Results: mx.inbox.example; spf=Pass smtp.mailfrom=campus.example\n'
                     'Authentication-Results: relay.test; dkim=pass header.d=campus.example; dmarc=pass\n'
                     'From: news@campus.example\n\nHi\n')
    got = m.auth_results(msg)
    expect(got == {'spf': 'pass', 'dkim': 'none', 'dmarc': 'none'},
           f"expected spf 'pass' in lower case, and 'none' for the checks your server did not write, got {short(got, 90)}")


@check('lookalike(): swapped characters, one letter off, or the name inside another domain')
def _():
    m = a()
    for domain, want in [('kestre1bank.example', 'kestrelbank.example'), ('c1oudvau1t.example', 'cloudvault.example'),
                         ('parcel0.example', 'parcelo.example'), ('universlty.example', 'university.example'),
                         ('kestrelbanks.example', 'kestrelbank.example'),
                         ('kestrelbank.example.secure-login.test', 'kestrelbank.example'),
                         ('cloudvault-support.test', 'cloudvault.example')]:
        got = m.lookalike(domain)
        expect(got == want, f'lookalike({domain!r}) should be {want!r}, got {short(got)}')


@check('lookalike(): punycode is decoded first; the real domains and their subdomains are fine')
def _():
    m = a()
    got = m.lookalike(FAKE_KESTREL)
    expect(got == 'kestrelbank.example',
           f'{FAKE_KESTREL} is kestrelbank.example with a Cyrillic e: expected kestrelbank.example, got {short(got)}')
    for domain in ['kestrelbank.example', 'mail.kestrelbank.example', 'links.parcelo.example',
                   'portal.university.example', 'freemail.test', 'bulkmailer.test', 'inbox.example']:
        got = m.lookalike(domain)
        expect(got == '', f"lookalike({domain!r}) should be '', got {short(got)}")


@check('link_findings(): link text that shows one address but goes to another')
def _():
    m = a()
    link = m.Link('www.parcelo.example/track', 'https://track-parcel.test/x?id=7')
    got = m.link_findings([link])
    expect(signs(got) == ['link mismatch'],
           f'text www.parcelo.example/track that goes to track-parcel.test: expected link mismatch, got {short(signs(got))}')
    expect('track-parcel.test' in got[0].message and got[0].evidence == link.href,
           f'the message should name track-parcel.test and the evidence should be the link, got {short(got[0], 120)}')
    for link in [m.Link('www.kestrelbank.example', 'https://www.kestrelbank.example/statements'),
                 m.Link('Read more', 'https://links.parcelo.example/r/1'),
                 m.Link('https://www.parcelo.example', 'https://links.parcelo.example/r/2')]:
        got = m.link_findings([link])
        expect(got == [], f'{link.text!r} going to {link.href} is fine, got {short(signs(got))}')


@check('link_findings(): IP addresses, shorteners, punycode, look-alikes and plain http')
def _():
    m = a()
    for link, want in [(m.Link('Pay now', 'https://203.0.113.45/pay'), ['ip link']),
                       (m.Link('Upgrade', 'https://tinylink.example/cv'), ['shortener']),
                       (m.Link('Track it', 'https://bit.ly/3xYz'), ['shortener']),
                       (m.Link('Secure it', f'https://{FAKE_KESTREL}/secure'), ['look-alike link', 'punycode']),
                       (m.Link('Sign in', 'https://kestre1bank.example/login'), ['look-alike link']),
                       (m.Link('Old timetable', 'http://portal.university.example/old'), ['http link'])]:
        got = m.link_findings([link])
        expect(signs(got) == want, f'{link.href}: expected {want}, got {short(signs(got), 90)}')
        expect(all(f.evidence == link.href for f in got), f'{link.href}: the evidence should be the link itself')


@check('link_findings(): the same link twice counts once; mailto: and empty links give nothing')
def _():
    m = a()
    pay = m.Link('Pay now', 'http://203.0.113.45/pay')
    one, two = m.link_findings([pay]), m.link_findings([pay, m.Link(pay.text, pay.href)])
    expect(signs(one) == ['http link', 'ip link'], f'expected ip link and http link, got {short(signs(one))}')
    expect(len(two) == len(one), f'the same link twice should give the same {len(one)} findings, got {len(two)}')
    got = m.link_findings([m.Link('Write to us', 'mailto:help@kestrelbank.example'), m.Link('Top', '#top'),
                           m.Link('', '')])
    expect(got == [], f'mailto:, #top and empty links should give no findings, got {short(signs(got))}')


@check('lure_findings(): wording that rushes you or asks for secrets, even across line breaks')
def _():
    m = a()
    got = m.lure_findings('Action required', 'Your account will be\nsuspended within 24\nhours. To keep it, '
                                             'verify   your account.')
    found = {f.sign: f for f in got}
    expect(sorted(found) == ['asks', 'urgent'], f'expected urgent and asks, got {short(signs(got))}')
    for phrase in ('will be suspended', 'within 24 hours'):
        expect(phrase in found['urgent'].evidence,
               f"the urgent evidence should list {phrase!r}, got {short(found['urgent'].evidence)}")
    expect('verify your account' in found['asks'].evidence,
           f"the asks evidence should list 'verify your account', got {short(found['asks'].evidence)}")
    got = m.lure_findings('FINAL NOTICE: pay the fee', 'Hello Asha, the details are below.')
    expect(signs(got) == ['asks', 'urgent'],
           f'phrases in the subject count too, in capitals or not: expected urgent and asks, got {short(signs(got))}')
    got = m.lure_findings('Urgent', 'Act now. Urgent: enter your password, then enter your PIN immediately.')
    expect(signs(got) == ['asks', 'urgent'],
           f'each sign is one finding, however many phrases match: got {short(signs(got), 90)}')


@check('lure_findings(): "Do not share this code" is advice; a greeting without a name')
def _():
    m = a()
    got = m.lure_findings('Your one-time code', "Your code is 482913.\n\nDo not share this code with anyone. Never "
                                                "enter your\npassword on another site, and don't send your OTP to anyone.")
    expect(got == [], f'advice that tells you not to do something is not a lure, got {short(signs(got))}')
    got = m.lure_findings('Your statement', 'Dear Customer,\n\nYour statement is ready.')
    expect(signs(got) == ['generic greeting'], f'"Dear Customer": expected generic greeting, got {short(signs(got))}')
    got = m.lure_findings('Your statement', 'Dear Asha,\n\nYour statement is ready.')
    expect(got == [], f'"Dear Asha" uses a name, so expected no findings, got {short(signs(got))}')


@check('risk(): each sign counts once, the score stops at 100, and the level comes from LEVELS')
def _():
    m = a()
    for found, want in [([], (0, 'Low')), (['urgent'], (15, 'Low')),
                        (['spf none', 'dkim none', 'generic greeting', 'http link'], (20, 'Medium')),
                        (['link mismatch', 'link mismatch', 'urgent'], (40, 'Medium')),
                        (['dmarc fail', 'link mismatch'], (50, 'High')),
                        (['look-alike sender', 'look-alike link', 'urgent'], (75, 'High')),
                        (['look-alike sender', 'look-alike link', 'dkim fail'], (80, 'Very high')),
                        (list(m.POINTS), (100, 'Very high'))]:
        got = m.risk([m.Finding(sign, f'message {i}') for i, sign in enumerate(found)])
        expect(tuple(got) == want, f'risk() of {short(found, 70)} should be {want}, got {short(got)}')


@check('analyse(): every practice phishing email is Medium or higher, every genuine one is Low')
def _():
    m = a()
    for path in sorted(INBOX.glob('*.eml')):
        got = m.analyse(path)
        why = ', '.join(f.sign for f in got.findings) or 'no signs'
        if path.stem.startswith('legit'):
            expect(got.level == 'Low', f'{path.name} is genuine, but it scored {got.score} ({short(why, 90)})')
        else:
            expect(got.score >= 20, f'{path.name} is phishing, but it scored only {got.score} ({short(why, 90)})')


@check('mailcheck.py rates the inbox and writes a report that email text cannot change')
def _():
    mailcheck = load('mailcheck')
    folder = workdir()
    report, notes = folder / 'report.html', folder / 'notes.txt'
    notes.write_text('Parcel fee email: <script>alert(1)</script>\n\nA second paragraph.\n', encoding='utf-8')
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = mailcheck.main([str(folder / 'data' / 'inbox'), '--report', str(report), '--notes', str(notes)])
    text = out.getvalue()
    expect(code == 0 and '10 emails' in text and 'phish-parcel-fee' in text,
           f'expected a table of the 10 emails, got {short(text[-160:], 160)}')
    html = report.read_text(encoding='utf-8')
    expect('&lt;b&gt;New sign-in&lt;/b&gt;' in html and '<b>New sign-in' not in html,
           'the subject "<b>New sign-in</b>" should show as text in the report, not turn into bold HTML')
    expect('&lt;script&gt;' in html and '<script>' not in html,
           'your notes should show as text in the report, not run as HTML')

# ---------------------------------------------------------------- run them
if __name__ == '__main__':
    say('Checking your code\n')
    for name, fn in CHECKS:
        err = run_one(fn)
        results.append(err is None)
        say(f'  {"PASS" if err is None else "FAIL"}  {name}')
        if err is not None:
            say(f'        {explain(err)}')
    passed = sum(results)
    say(f'\n{passed} of {len(results)} checks passed.')
    if passed == len(results):
        say('Your code does everything the checker tests. Now work through the test plan in the guide.')
    OUT.flush()
    os._exit(0 if passed == len(results) else 1)
