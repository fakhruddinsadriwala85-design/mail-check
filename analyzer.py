"""analyzer.py: reads an email and lists the signs that it may be phishing, with a risk score.

Done for you: reading .eml files, the route the email took (Received), its text, links and attachments,
registered_domain(), edit_distance(), skeleton(), header_findings(), attachment_findings() and analyse(),
which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.

It never opens a link or an attachment: it only reads the email file.
"""
from __future__ import annotations

import ipaddress
import re
import email.utils
from dataclasses import dataclass
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

TRUSTED_SERVER = 'mx.inbox.example'    # your own mail server: only its Authentication-Results count

# Organisations you deal with: their real domains and names. A look-alike of one of these is a strong sign.
KNOWN_DOMAINS = {
    'kestrelbank.example': 'Kestrel Bank',
    'parcelo.example': 'Parcelo',
    'cloudvault.example': 'CloudVault',
    'university.example': 'Greenfield University',
}
FREE_MAIL = {'freemail.test', 'gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com', 'proton.me', 'rediffmail.com'}
SHORTENERS = {'bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'tinylink.example'}
# Endings that belong to a registry, not to one organisation: kestrelbank.co.in is registered as a whole.
# The full list is the Public Suffix List (publicsuffix.org).
TWO_PART_SUFFIXES = {'co.in', 'ac.in', 'gov.in', 'org.in', 'net.in', 'edu.in', 'co.uk', 'ac.uk', 'com.au'}
# Characters that look like others: digits and signs, and Cyrillic letters that look like Latin ones.
LOOK_ALIKE = {'0': 'o', '1': 'l', '3': 'e', '5': 's', '@': 'a', '$': 's', '|': 'l',
              chr(0x430): 'a', chr(0x435): 'e', chr(0x43E): 'o', chr(0x440): 'p', chr(0x441): 'c',
              chr(0x445): 'x', chr(0x456): 'i'}
RISKY_EXTENSIONS = {'.exe', '.scr', '.com', '.bat', '.cmd', '.js', '.vbs', '.ps1', '.hta', '.html', '.htm',
                    '.iso', '.img', '.lnk', '.jar', '.msi'}

# How many points each sign adds to the risk score. Each sign counts once, and the score stops at 100.
POINTS = {
    'spf fail': 20, 'spf softfail': 10, 'spf none': 5,
    'dkim fail': 20, 'dkim none': 5,
    'dmarc fail': 25,
    'reply elsewhere': 15, 'bounce elsewhere': 5, 'name mismatch': 20, 'free mail title': 15,
    'look-alike sender': 30,
    'link mismatch': 25, 'ip link': 20, 'shortener': 10, 'punycode': 20, 'look-alike link': 30, 'http link': 5,
    'urgent': 15, 'asks': 20, 'generic greeting': 5,
    'risky attachment': 25,
}
LEVELS = [(80, 'Very high'), (50, 'High'), (20, 'Medium'), (0, 'Low')]

# Wording that rushes the reader, and wording that asks for something an attacker wants (lower case).
URGENT = [r'within (?:\d+ hours?|the hour)', r'immediately', r'urgent(?:ly)?', r'\bact now', r'final notice',
          r'will be (?:suspended|deleted|closed|blocked|returned)', r'unusual (?:sign-in|activity)',
          r'legal action', r'late fee']
ASKS = [r'(?:enter|confirm|type|update) your (?:password|pin|card|bank)',
        r'(?:share|send|enter|tell us) (?:the|your|this) (?:otp|one-time code|code|pin)', r'the otp we send',
        r'verify your account', r'(?:pay|clear) the (?:fee|charge|amount)', r'gift cards?', r'send me the codes',
        r'open the attach(?:ed|ment)', r'keep this (?:confidential|between us)']
GREETING = r'\bdear (?:customer|user|member|client|account holder|sir|madam|valued customer)\b'
TITLES = r'\b(?:principal|director|dean|ceo|cfo|manager|head|professor|hr)\b'


@dataclass
class Sender:
    """Who the email says it is from."""
    name: str                  # the display name, such as Kestrel Bank Security
    address: str               # security@kestre1bank.example
    domain: str                # kestre1bank.example, in lower case
    reply_domain: str          # the Reply-To domain, or '' when there is none
    return_domain: str         # the Return-Path domain (where bounces go), or ''


@dataclass
class Link:
    text: str                  # what the reader sees
    href: str                  # where it really goes


@dataclass
class Finding:
    sign: str                  # a key of POINTS
    message: str               # plain words for the report
    evidence: str = ''         # the part of the email that shows it

    @property
    def points(self) -> int:
        return POINTS[self.sign]


@dataclass
class Analysis:
    file: str
    subject: str
    sender: Sender
    auth: dict
    route: list[str]
    links: list[Link]
    attachments: list[str]
    findings: list[Finding]
    score: int
    level: str


# ------------------------------------------------------------------------------ reading an email (done)
def read_email(path) -> EmailMessage:
    with open(path, 'rb') as f:
        return BytesParser(policy=policy.default).parse(f)


def body_text(msg: EmailMessage) -> str:
    """The plain text of the email, or its HTML with the tags taken out."""
    part = msg.get_body(preferencelist=('plain', 'html'))
    if part is None:
        return ''
    text = part.get_content()
    if part.get_content_type() == 'text/html':
        text = re.sub(r'<[^>]+>', ' ', text)
    return text


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.found, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == 'a':
            self._href, self._text = dict(attrs).get('href') or '', []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self._href is not None:
            self.found.append(Link(' '.join(''.join(self._text).split()), self._href.strip()))
            self._href = None


def links(msg: EmailMessage) -> list[Link]:
    """Every link: <a href> in the HTML (text and target), then web addresses written in the plain text."""
    found: list[Link] = []
    html = msg.get_body(preferencelist=('html',))
    if html is not None:
        parser = _Anchors()
        parser.feed(html.get_content())
        found += parser.found
    plain = msg.get_body(preferencelist=('plain',))
    if plain is not None:
        for url in re.findall(r'https?://[^\s<>"]+', plain.get_content()):
            url = url.rstrip('.,;:!?)')
            if all(url != link.href for link in found):
                found.append(Link(url, url))
    return found


def attachments(msg: EmailMessage) -> list[str]:
    return [part.get_filename() or '(no name)' for part in msg.iter_attachments()]


def route(msg: EmailMessage) -> list[str]:
    """The servers the email passed through, first to last, from its Received headers (newest is on top)."""
    hops = []
    for header in reversed(msg.get_all('Received', [])):
        text = ' '.join(str(header).split())
        sent = re.search(r'from (\S+)', text)
        ip = re.search(r'\[([0-9a-fA-F.:]+)\]', text)
        by = re.search(r'by (\S+)', text)
        hops.append(f'{sent.group(1) if sent else "?"} [{ip.group(1) if ip else "?"}] -> {by.group(1) if by else "?"}')
    return hops


# ------------------------------------------------------------------------------ domains (done)
def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or '').lower()
    except ValueError:
        return ''


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    """The part of a name its owner registered: mail.kestrelbank.example -> kestrelbank.example,
    portal.kestrelbank.co.in -> kestrelbank.co.in. An IP address stays as it is."""
    host = host.lower().rstrip('.')
    if is_ip(host):
        return host
    labels = host.split('.')
    keep = 3 if '.'.join(labels[-2:]) in TWO_PART_SUFFIXES else 2
    return '.'.join(labels[-keep:])


def shown_host(text: str) -> str:
    """The web address a link's text shows, such as www.kestrelbank.example, or '' (for 'Pay now')."""
    m = re.search(r'(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?=[/:\s.,;!?)]|$)', text.lower())
    return m.group(1) if m else ''


def edit_distance(a: str, b: str) -> int:
    """How many single letters to add, remove or change to turn a into b."""
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def skeleton(text: str) -> str:
    """What text looks like to a reader: look-alike characters swapped back, rn read as m, vv as w."""
    text = ''.join(LOOK_ALIKE.get(ch, ch) for ch in text.lower())
    return text.replace('rn', 'm').replace('vv', 'w')


def decode_punycode(host: str) -> str:
    """xn--kstrelbank-ksi.example -> the name as it really is, letters from other alphabets included."""
    labels = []
    for label in host.split('.'):
        try:
            labels.append(label.encode('ascii').decode('idna') if label.startswith('xn--') else label)
        except (UnicodeError, ValueError):
            labels.append(label)
    return '.'.join(labels)


# ------------------------------------------------------------------------------ TODO 1: the sender
def sender(msg: EmailMessage) -> Sender:
    """Read sender details from email headers."""
    from_header = msg['From']
    address = from_header.addresses[0] if from_header and from_header.addresses else None

    name = address.display_name if address else ''
    email_address = address.addr_spec.lower() if address else ''
    domain = address.domain.lower() if address and address.domain else ''

    reply_header = msg['Reply-To']
    reply_address = reply_header.addresses[0] if reply_header and reply_header.addresses else None
    reply_domain = reply_address.domain.lower() if reply_address and reply_address.domain else ''

    return_path = msg.get('Return-Path', '')
    bounce_address = email.utils.parseaddr(return_path)[1].lower()
    return_domain = bounce_address.split('@')[-1] if '@' in bounce_address else ''

    return Sender(
        name=name,
        address=email_address,
        domain=domain,
        reply_domain=reply_domain,
        return_domain=return_domain
    )



# ------------------------------------------------------------------------------ TODO 2: SPF, DKIM and DMARC
def auth_results(msg: EmailMessage, trusted: str = TRUSTED_SERVER) -> dict[str, str]:
    results = {'spf': 'none', 'dkim': 'none', 'dmarc': 'none'}

    for header in msg.get_all('Authentication-Results', []):
        parts = header.split(';')
        server = parts[0].strip().lower()

        if server != trusted.lower():
            continue

        auth_text = ';'.join(parts[1:]).lower()

        for check in results:
            match = re.search(
                rf'\b{check}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b',
                auth_text
            )
            if match:
                results[check] = match.group(1)

        break

    return results


# ------------------------------------------------------------------------------ TODO 3: look-alike domains
def lookalike(domain: str) -> str:
    """Detect domains imitating known organisations."""
    domain = domain.lower().strip().rstrip('.')

    try:
        domain = domain.encode('ascii').decode('idna')
    except (UnicodeError, ValueError):
        pass

    registered = registered_domain(domain)

    for known_domain, name in KNOWN_DOMAINS.items():
        if registered == known_domain:
            return ''

        known_name = known_domain.split('.')[0]

        if skeleton(registered) == skeleton(known_domain):
            return known_domain

        if edit_distance(registered, known_domain) == 1:
            return known_domain

        if known_name in domain:
            return known_domain

    return ''


# ------------------------------------------------------------------------------ the headers (done)
AUTH_MESSAGES = {
    'spf fail': 'SPF failed: this server may not send for the domain',
    'spf softfail': 'SPF soft-failed: this server probably may not send for the domain',
    'spf none': 'No SPF result: the domain lists no servers that may send for it',
    'dkim fail': 'DKIM failed: the signature does not match, so it may have been changed',
    'dkim none': 'No DKIM signature: nothing proves which domain sent it',
    'dmarc fail': 'DMARC failed: neither SPF nor DKIM passed for the From domain',
}


def header_findings(s: Sender, auth: dict[str, str]) -> list[Finding]:
    found = []
    for method in ('spf', 'dkim', 'dmarc'):
        sign = f'{method} {auth.get(method, "none")}'
        if sign in AUTH_MESSAGES:
            found.append(Finding(sign, AUTH_MESSAGES[sign], f'{method}={auth.get(method, "none")}'))
    mine = registered_domain(s.domain)
    if s.reply_domain and registered_domain(s.reply_domain) != mine:
        found.append(Finding('reply elsewhere', f'Replies go to another domain: {s.reply_domain}', s.reply_domain))
    if s.return_domain and registered_domain(s.return_domain) != mine:
        found.append(Finding('bounce elsewhere', f'Bounces go to another domain: {s.return_domain}', s.return_domain))
    known = lookalike(s.domain)
    if known:
        found.append(Finding('look-alike sender', f"The sender's domain imitates {known}", s.address))
    for domain, brand in KNOWN_DOMAINS.items():
        if brand.lower() in s.name.lower() and mine not in KNOWN_DOMAINS:
            found.append(Finding('name mismatch', f'Uses the name {brand}, but comes from another domain', s.name))
            break
    else:
        shown = re.search(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', s.name)
        if shown and shown.group(0).lower() != s.address:
            found.append(Finding('name mismatch', f'The name shows another address: {shown.group(0)}', s.name))
    if re.search(TITLES, s.name, re.IGNORECASE) and mine in FREE_MAIL:
        found.append(Finding('free mail title', f'"{s.name}" uses a free email service', s.address))
    return found


# ------------------------------------------------------------------------------ TODO 4: the links
def link_findings(found_links: list[Link]) -> list[Finding]:
    """Find suspicious signs in email links."""
    findings = []
    seen = set()

    def add(sign: str, message: str, evidence: str):
        key = (sign, message)
        if key not in seen:
            seen.add(key)
            findings.append(Finding(sign, message, evidence))

    for link in found_links:
        href = (link.href or '').strip()
        if not href:
            continue

        if href.lower().startswith('mailto:'):
            continue

        host = host_of(href)
        if not host:
            continue

        address = host

        shown = shown_host(link.text or '')
        if shown:
            if registered_domain(shown) != registered_domain(host):
                add('link mismatch', f'Link displays {shown} but leads to {host}', href)

        try:
            ipaddress.ip_address(host)
            add('ip link', f'Link uses an IP address: {address}', href)
        except ValueError:
            pass

        if host in SHORTENERS:
            add('shortener', f'Link uses a URL shortener: {address}', href)

        if any(part.startswith('xn--') for part in host.split('.')):
            add('punycode', f'Link uses a punycode domain: {address}', href)

        if lookalike(host):
            add('look-alike link', f'Link uses a look-alike domain: {address}', href)

        if href.lower().startswith('http://'):
            add('http link', f'Link uses an insecure HTTP address: {address}', href)

    return findings


# ------------------------------------------------------------------------------ TODO 5: the wording
def lure_findings(subject: str, text: str) -> list[Finding]:
    """Detect urgent wording and requests for sensitive information."""
    combined = re.sub(r'\s+', ' ', f'{subject} {text}').lower()
    findings = []

    def matches(patterns):
        found = []
        for pattern in patterns:
            for match in re.finditer(pattern, combined):
                start = match.start()
                previous = combined[max(0, start - 20):start]

                if re.search(r"\b(?:not|never)\b|n't", previous):
                    continue

                phrase = match.group(0)
                if phrase not in found:
                    found.append(phrase)

        return found

    urgent_matches = matches(URGENT)
    if urgent_matches:
        findings.append(Finding(
            'urgent',
            'The email uses urgent or threatening wording.',
            ', '.join(urgent_matches)
        ))

    asks_matches = matches(ASKS)
    if asks_matches:
        findings.append(Finding(
            'asks',
            'The email asks for sensitive information or payment.',
            ', '.join(asks_matches)
        ))

    greeting_match = re.search(GREETING, combined)
    if greeting_match:
        findings.append(Finding(
            'generic greeting',
            'The email uses a generic greeting instead of your name.',
            greeting_match.group(0)
        ))

    return findings


# ------------------------------------------------------------------------------ attachments (done)
def attachment_findings(names: list[str]) -> list[Finding]:
    found = []
    for name in names:
        lower = name.lower()
        ext = Path(lower).suffix
        if ext in RISKY_EXTENSIONS and len(Path(lower).suffixes) > 1:
            found.append(Finding('risky attachment', f'A double extension hides the real file type: {name}', name))
        elif ext in RISKY_EXTENSIONS:
            found.append(Finding('risky attachment', f'An attachment can run as a program or a web page: {name}',
                                 name))
    return found


# ------------------------------------------------------------------------------ TODO 6: the score
def risk(findings: list[Finding]) -> tuple[int, str]:
    """Calculate the email risk score and level."""
    seen_signs = set()
    score = 0

    for finding in findings:
        if finding.sign not in seen_signs:
            seen_signs.add(finding.sign)
            score += POINTS.get(finding.sign, 0)

    score = min(score, 100)

    for minimum, level in LEVELS:
        if score >= minimum:
            return score, level

    return score, 'Low'


# ------------------------------------------------------------------------------ everything together (done)
def analyse(path) -> Analysis:
    msg = read_email(path)
    subject = str(msg['Subject'] or '')
    s = sender(msg)
    auth = auth_results(msg)
    found_links, names = links(msg), attachments(msg)
    findings = (header_findings(s, auth) + link_findings(found_links) + lure_findings(subject, body_text(msg))
                + attachment_findings(names))
    findings.sort(key=lambda f: -f.points)
    score, level = risk(findings)
    return Analysis(Path(path).name, subject, s, auth, route(msg), found_links, names, findings, score, level)
