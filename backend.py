import html
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

URL = re.compile(r'\b(?:https?://|www\.)[^\s<>"\']+', re.I)
REQUEST_CUE = re.compile(r'\b(?:please|kindly|you (?:must|need to|should|are required to)|(?:can|could|would) you|we (?:need|ask) you to)\b|^\s*(?:to|by|before)\b.{0,110},', re.I)
NEGATION = re.compile(r"\b(?:not|never|don't|do not|no need to|inte|aldrig)\b", re.I)
SECRET = r'(?:passwords?|passcodes?|pins?|otps?|credentials?|(?:one[- ]time|verification|security|2fa|mfa)\s+(?:codes?|passwords?))'
CREDENTIAL = re.compile(r'\b(?:enter|send|share|provide|submit|reply(?: to (?:this )?(?:email|message))? with|type|upload|confirm|verify|asks? for|requires?)\b.{0,70}?\b' + SECRET + r'\b', re.I)
PAYMENT = re.compile(r'\b(?:(?:pay|settle|remit)\b(?!\s+attention)|(?:arrange|make|submit|complete|requires?)\b.{0,35}?\bpayment\b|(?:send|wire|transfer|arrange)\b.{0,70}?(?:\b(?:money|funds|\d+(?:[.,]\d+)?\s*(?:USD|EUR|GBP)|(?:USD|EUR|GBP)\s*\d+)\b|[$€£]\s*\d+)|(?:buy|purchase)\b.{0,70}?\bgift\s+cards?\b)', re.I)
IMMEDIATE = re.compile(r'\b(?:urgent(?:ly)?|asap|immediately|right away|without delay|by (?:today|tomorrow|tonight|end of day|eod)|(?:deadline(?: is)?|due|expires?) (?:today|tomorrow|tonight)|(?:act|respond|reply|pay) (?:now|today))\b', re.I)
CLOCK = re.compile(r'\b(?:by|before|until)\b.{0,70}?(?:\b(?:today|tomorrow|tonight|noon|midnight)\b|\b\d{1,2}(?::\d{2})?\s*[ap]\.?m\.?|\b(?:[01]?\d|2[0-3]):[0-5]\d\b)', re.I)
WITHIN = re.compile(r'\bwithin\s+(\d+)\s+(minutes?|hours?|days?)\b', re.I)
DEADLINE = re.compile(r'\b(?:by|before|until|due(?: on| by)?|deadline(?: is)?|expires?(?: on| at)?)\s*:?\s*(\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?)', re.I)

LOGIN = re.compile(r'\b(?:log\s+in|sign\s+in|authenticate|logga\s+in|login\s+(?:to|at|via))\b', re.I)
ACCOUNT = re.compile(r'\b(?:accounts?|portalkonton?|konton?|kontot|konto\w*|user\s+profiles?)\b', re.I)
ACCOUNT_ACTION = re.compile(r'\b(?:verif\w*|confirm\w*|bekräft\w*|reactivat\w*|activate|active|aktiv\w*|upgrade|uppgrader\w*|update\w*)\b', re.I)
OFFICIAL = re.compile(r'\b(?:official|institutional|university|officiell\w*|universitetets|lärosätets)\b', re.I)
PORTAL = re.compile(r'\b(?:portals?|websites?|login\s+pages?|webbportal\w*|webbplats\w*|inloggningssid\w*)\b', re.I)
ADMIN = re.compile(r'\b(?:system\s+(?:upgrade|maintenance|update)|account\s+(?:verification|maintenance)|systemuppgrader\w*|systemunderhåll|kontoverifier\w*|administration|it\s+department|it-avdelning)\b', re.I)
CONSEQUENCE = re.compile(r'\b(?:suspend\w*|delet\w*|remov\w*|deactivat\w*|los(?:e|ing)\s+access|avstäng\w*|inaktiv\w*|radera\w*|tas\s+bort|förlor\w*\s+åtkomst)\b', re.I)
RESOURCE = re.compile(r'\b(?:exam\s+results?|grades?|results?|documents?|reports?|files?|tentamensresultat|betyg|resultat|dokument|rapporter?)\b', re.I)
AVAILABLE = re.compile(r'\b(?:available|ready|published|posted|view|access|tillgänglig\w*|publicerad\w*|visa|visas|finns)\b', re.I)
NAVIGATE = re.compile(r'\b(?:click|open|visit|follow\s+the\s+link|access|klicka|öppna|besök|länken)\b', re.I)
LOGIN_PATH = re.compile(r'/(?:login|log-in|signin|sign-in|sso|auth)(?:[/?#._-]|$)', re.I)


def _normalize_newlines(text):
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _part_text(part):
    """Decoded text of a MIME part; tolerates unknown/bad charsets."""
    try:
        if part.get_content_charset() is None:      # undeclared charset: assume UTF-8
            raise LookupError
        content = part.get_content()
    except (LookupError, UnicodeError):
        payload = part.get_payload(decode=True) or b""
        content = payload.decode("utf-8", errors="replace")
    return _normalize_newlines(content) if isinstance(content, str) else ""


def parse_email(raw):
    """Return {"subject", "from", "reply_to", "date", "body", "html"} as strings.

    body = text/plain content, html = text/html content (each one string, line
    breaks preserved, multiple parts joined with a newline). Anything missing is "".
    """
    # Parse from bytes so raw 8-bit (non-ASCII) bodies decode via their charset.
    message = BytesParser(policy=policy.default).parsebytes(raw.encode("utf-8", "surrogateescape"))
    result = {"subject": "", "from": "", "reply_to": "", "date": "", "body": "", "html": ""}
    if not list(message.keys()):
        
        result["body"] = _normalize_newlines(raw)
    else:
        for key, header in (("subject", "Subject"), ("from", "From"),
                            ("reply_to", "Reply-To"), ("date", "Date")):
            result[key] = str(message.get(header, "") or "")
        plain, markup = [], []
        for part in message.walk():
            kind = part.get_content_type()
            if kind not in ("text/plain", "text/html"):
                continue
            if part.get_content_disposition() == "attachment":
                continue
            (plain if kind == "text/plain" else markup).append(_part_text(part))
        result["body"] = "\n".join(plain)
        result["html"] = "\n".join(markup)

    # TEMPORARY: output of the JSON
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    return result


def clean_html(text):
    text = html.unescape(text)
    return re.sub(r'(?is)<(script|style)\b[^>]*>.*?</\1>', ' ', text)


def hide_url(match):
    url = match.group()
    punctuation = url[len(url.rstrip(".,;!")):]
    return " LINK " + punctuation


def clauses(text):
    text = clean_html(text).replace("’", "'")
    text = re.sub(r'(?i)<br\s*/?>|</(?:p|div|li)>', '\n', text)
    text = re.sub(r'<[^>]+>', ' ', text)
    text = URL.sub(hide_url, text)
    text = re.sub(r'(?i)\b([ap])\.m\.', r'\1m', text)
    return [line.strip() for line in re.split(r'(?<=[.!?;])\s+|\n+', text) if line.strip()]


def requests(lines, pattern):
    found = []
    for line in lines:
        for match in pattern.finditer(line):
            before = line[:match.start()]
            direct = not before.strip() or REQUEST_CUE.search(before)
            if re.match(r'^(?:urgent|important|action required)\s*:\s*$', before, re.I):
                direct = True
            if re.match(r'(?:asks? for|requires?)\b', match.group(), re.I):
                direct = True
            context = line[max(0, match.start() - 35):match.end()]
            if direct and not NEGATION.search(context):
                found.append(line)
                break
    return found


def urgent(line, sent, hours):
    for match in IMMEDIATE.finditer(line):
        if not NEGATION.search(line[max(0, match.start() - 20):match.start()]):
            return True
    if not re.search(r'\b\d{4}-\d{2}-\d{2}\b', line):
        for match in CLOCK.finditer(line):
            if not NEGATION.search(line[max(0, match.start() - 25):match.start()]):
                return True
    for match in WITHIN.finditer(line):
        duration = int(match.group(1))
        unit = match.group(2).lower()
        if unit.startswith("minute"):
            duration /= 60
        elif unit.startswith("day"):
            duration *= 24
        if duration <= hours and not NEGATION.search(line[max(0, match.start() - 20):match.start()]):
            return True
    if sent is None:
        return False
    for match in DEADLINE.finditer(line):
        if NEGATION.search(line[max(0, match.start() - 25):match.start()]):
            continue
        try:
            stamp = match.group(1).replace("Z", "+00:00")
            due = datetime.fromisoformat(stamp)
        except ValueError:
            continue
        if len(stamp) == 10:
            due = due.replace(hour=23, minute=59, second=59)
        due = due.replace(tzinfo=due.tzinfo or sent.tzinfo)
        if timedelta(0) <= due - sent <= timedelta(hours=hours):
            return True
    return False


class _HTMLLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.href = None
        self.label = ""

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.href = dict(attrs).get("href")
            self.label = ""

    def handle_data(self, data):
        if self.href is not None:
            self.label += data

    def handle_endtag(self, tag):
        if tag == "a" and self.href is not None:
            self.links.append((self.href, self.label.strip()))
            self.href = None


def host_of(url):
    try:
        parsed = urlsplit(url if not url.lower().startswith("www.") else "https://" + url)
        return (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def in_domains(host, domains):
    return bool(host) and any(host == d or host.endswith("." + d) for d in domains if d)


def extract_links(text):
    text = clean_html(text)
    parser = _HTMLLinks()
    parser.feed(text)
    markdown = r'\[([^\]]+)\]\((https?://[^\s)]+)\)'
    candidates = parser.links + [(url, label) for label, url in re.findall(markdown, text, re.I)]

    plain = re.sub(r'(?is)<a\b[^>]*>.*?</a\s*>', " ", text)
    plain = re.sub(markdown, " ", plain, flags=re.I)
    candidates += [(match.group(), "") for match in URL.finditer(plain)]
    links = {}
    for url, label in candidates:
        url = html.unescape(url).rstrip(".,;!?)")
        host = host_of(url)
        if not host or not url.lower().startswith(("http://", "https://", "www.")):
            continue
        if url not in links or (label and not links[url]["label"]):
            links[url] = {"url": url, "host": host, "label": label}
    return list(links.values())


def present_unnegated(lines, pattern):
    for line in lines:
        for match in pattern.finditer(line):
            if not NEGATION.search(line[max(0, match.start() - 25):match.start()]):
                return True
    return False


def extract_facts(email, urgency_hours=48, institution_domains=(), login_hosts=(), sender_roles=None):
    lines_subject = clauses(email.get("subject", ""))
    content = email.get("body", "") + "\n" + email.get("html", "")
    lines = lines_subject + clauses(content)
    text = clean_html(email.get("subject", "") + "\n" + content)
    links = extract_links(text)
    institution_domains = [d.lower().strip(".") for d in institution_domains]
    login_hosts = [d.lower().strip(".") for d in login_hosts]
    sender_address = parseaddr(email.get("from", ""))[1].lower()
    reply_address = parseaddr(email.get("reply_to", ""))[1].lower()
    sender_domain = sender_address.rsplit("@", 1)[-1] if "@" in sender_address else ""
    reply_domain = reply_address.rsplit("@", 1)[-1] if "@" in reply_address else ""
    role = (sender_roles or {}).get(sender_address, "unknown")

    try:
        sent = parsedate_to_datetime(email.get("date", ""))
        sent = sent.replace(tzinfo=sent.tzinfo or timezone.utc)
    except (TypeError, ValueError, IndexError):
        sent = None

    credentials = requests(lines, CREDENTIAL)
    urgent_lines = [line for line in lines if urgent(line, sent, urgency_hours)]
    login_prompt = present_unnegated(lines, LOGIN)
    account_action = any(ACCOUNT.search(line) and ACCOUNT_ACTION.search(line) for line in lines)
    portal_claim = any(OFFICIAL.search(line) and PORTAL.search(line) for line in lines)
    admin_claim = bool(ADMIN.search(text)) and bool(ACCOUNT.search(text))
    consequence = any(ACCOUNT.search(line) and CONSEQUENCE.search(line) for line in lines)
    resource_notice = any(RESOURCE.search(line) and AVAILABLE.search(line) for line in lines)

    label_mismatch = False
    userinfo = False
    ip_link = False
    insecure_link = False
    login_path = False
    for link in links:
        target = link["url"]
        parsed = urlsplit(target if not target.startswith("www.") else "https://" + target)
        visible_host = host_of(link["label"].strip()) if re.match(
            r'^(?:https?://|www\.)', link["label"].strip(), re.I) else ""
        if visible_host and not in_domains(link["host"], [visible_host]):
            label_mismatch = True
        userinfo |= parsed.username is not None
        try:
            ipaddress.ip_address(link["host"])
            ip_link = True
        except ValueError:
            pass
        insecure_link |= parsed.scheme.lower() == "http"
        login_path |= bool(LOGIN_PATH.search(parsed.path))

    # A message with multiple links cannot reliably tell us which is the login target.
    single_link = len(links) == 1
    outside_org = bool(institution_domains) and any(
        not (in_domains(link["host"], institution_domains) or link["host"] in login_hosts) for link in links)
    outside_login_hosts = bool(login_hosts) and single_link and (
        links[0]["host"] not in login_hosts)

    return {
        "link": bool(links),
        "credential_request": bool(credentials),
        "payment_request": bool(requests(lines, PAYMENT)),
        "urgency": bool(urgent_lines),
        "credential_urgency": any(line in credentials or line in lines_subject for line in urgent_lines) and bool(credentials),
        "login_prompt": login_prompt,
        "account_action": account_action,
        "portal_claim": portal_claim,
        "admin_claim": admin_claim,
        "account_consequence": consequence,
        "resource_notice": resource_notice,
        "navigation_prompt": present_unnegated(lines, NAVIGATE),
        "outside_org_link": outside_org,
        "outside_login_hosts": outside_login_hosts,
        "sender_role_conflict": role == "student" and admin_claim,
        "reply_to_domain_difference": bool(reply_domain and sender_domain and reply_domain != sender_domain),
        "link_label_mismatch": label_mismatch,
        "url_userinfo": userinfo,
        "ip_address_link": ip_link,
        "http_link": insecure_link,
        "login_path_hint": login_path,
        "single_link": single_link,
        "sender_domain": sender_domain,
        "sender_role": role,
        "links": links,
        "trust_configured": bool(institution_domains and login_hosts),
    }
