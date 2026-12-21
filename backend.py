import html
import ipaddress
import json
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit, unquote

URL = re.compile(r'\b(?:https?://|www\.)[^\s<>"\']+', re.I)
REQUEST_CUE = re.compile(r'\b(?:please|kindly|you (?:must|need to|should|are required to)|(?:can|could|would) you|we (?:need|ask) you to)\b|^\s*(?:to|by|before)\b.{0,110},', re.I)
NEGATION = re.compile(r"\b(?:not|never|don't|do not|no need to|inte|aldrig)\b", re.I)
SECRET = r'(?:passwords?|passcodes?|pins?|otps?|credentials?|(?:one[- ]time|verification|security|2fa|mfa)\s+(?:codes?|passwords?))'
CREDENTIAL = re.compile(r'\b(?:enter|send|share|provide|submit|reply(?: to (?:this )?(?:email|message))? with|type|upload|confirm|verify|asks? for|requires?)\b.{0,70}?\b' + SECRET + r'\b', re.I)
PAYMENT = re.compile(r'\b(?:(?:pay|settle|remit)\b(?!\s+attention)|(?:arrange|make|submit|complete|requires?)\b.{0,35}?\bpayment\b|(?:send|wire|transfer|arrange)\b.{0,70}?(?:\b(?:money|funds|\d+(?:[.,]\d+)?\s*(?:USD|EUR|GBP)|(?:USD|EUR|GBP)\s*\d+)\b|[$€£]\s*\d+)|(?:buy|purchase)\b.{0,70}?\bgift\s+cards?\b)', re.I)
IMMEDIATE = re.compile(r'\b(?:urgent(?:ly)?|asap|immediately|right away|without delay|by (?:today|tomorrow|tonight|end of day|eod)|(?:deadline(?: is)?|due|expires?) (?:today|tomorrow|tonight)|(?:act|respond|reply|pay) (?:now|today))\b', re.I)
CLOCK = re.compile(r'\b(?:by|before|until)\b.{0,70}?(?:\b(?:today|tomorrow|tonight|noon|midnight)\b|\b\d{1,2}(?::\d{2})?\s*[ap]\.?m\.?|\b(?:[01]?\d|2[0-3]):[0-5]\d\b)', re.I)
WITHIN = re.compile(r'\bwithin\s+(\d{1,6})\s+(minutes?|hours?|days?)\b', re.I)
DEADLINE = re.compile(r'\b(?:by|before|until|due(?: on| by)?|deadline(?: is)?|expires?(?: on| at)?)\s*:?\s*(\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?)', re.I)

LOGIN = re.compile(r'\b(?:log[ -]+in|sign[ -]+in|authenticate|logga\s+in|login\s+(?:to|at|via))\b', re.I)
ACCOUNT = re.compile(r'\b(?:accounts?|portalkonton?|konton?|kontot|konto\w*|user\s+profiles?)\b', re.I)
ACCOUNT_ACTION = re.compile(r'\b(?:verif\w*|confirm\w*|bekräft\w*|reactivat\w*|activate|active|aktiv\w*|upgrade|uppgrader\w*|update\w*)\b', re.I)
OFFICIAL = re.compile(r'\b(?:official|institutional|university|officiell\w*|universitetets|lärosätets)\b', re.I)
PORTAL = re.compile(r'\b(?:portals?|websites?|login\s+pages?|webbportal\w*|webbplats\w*|inloggningssid\w*)\b', re.I)
ADMIN = re.compile(r'\b(?:system\s+(?:upgrade|maintenance|update)|account\s+(?:verification|maintenance)|systemuppgrader\w*|systemunderhåll|kontoverifier\w*|administration|it\s+department|it-avdelning)\b', re.I)
CONSEQUENCE = re.compile(r'\b(?:suspend\w*|suspension|delet\w*|remov\w*|deactivat\w*|los(?:e|ing)\s+access|avstäng\w*|inaktiv\w*|radera\w*|tas\s+bort|förlor\w*\s+åtkomst)\b', re.I)
RESOURCE = re.compile(r'\b(?:exam\s+results?|grades?|results?|documents?|reports?|files?|tentamensresultat|betyg|resultat|dokument|rapporter?)\b', re.I)
AVAILABLE = re.compile(r'\b(?:available|ready|published|posted|view|access|tillgänglig\w*|publicerad\w*|visa|visas|finns)\b', re.I)
NAVIGATE = re.compile(r'\b(?:click|open|visit|follow\s+the\s+link|access|klicka|öppna|besök|länken)\b', re.I)
LOGIN_PATH = re.compile(r'/(?:login|log-in|signin|sign-in|sso|auth|authenticate|oauth2?)(?:[/?#._-]|$)', re.I)


def _part_text(part):
    try:
        if part.get_content_charset() is None:      # undeclared charset: assume UTF-8
            raise LookupError
        content = part.get_content()
    except (LookupError, UnicodeError):
        payload = part.get_payload(decode=True) or b""
        content = payload.decode("utf-8", errors="replace")
    return content.replace("\r\n", "\n").replace("\r", "\n") if isinstance(content, str) else ""


def parse_email(raw):
    message = BytesParser(policy=policy.default).parsebytes(raw.encode("utf-8", "surrogateescape"))
    result = {"subject": "", "from": "", "reply_to": "", "date": "", "body": "", "html": ""}
    if not list(message.keys()):
        
        result["body"] = raw.replace("\r\n", "\n").replace("\r", "\n")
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

    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True) # TEMPORARY
    return result


def clean_html(text):
    text = re.sub(r'(?is)<!--.*?-->', ' ', text)
    text = re.sub(r'(?is)<head\b[^>]*>.*?</head>', ' ', text)
    text = html.unescape(text)
    text = text.replace("\xa0", " ")
    return re.sub(r'(?is)<(script|style)\b[^>]*>.*?</\1>', ' ', text)


def hide_url(match):
    url = match.group()
    end = len(url)
    while end and url[end - 1] in ".,;!?":
        end -= 1
    punctuation = url[end:]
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
        self.parts = []
        self.href = None
        self.label = ""

    def handle_starttag(self, tag, attrs):
        if tag in ("p", "div", "br", "li", "tr"):
            self.parts.append("\n")
        if tag == "img" and self.href is not None:
            self.label += " " + (dict(attrs).get("alt") or "")
        if tag == "a":
            self.href = dict(attrs).get("href")
            self.label = ""

    def handle_data(self, data):
        if not data:
            return
        if self.href is not None:
            self.label += data
        else:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.href is not None:
            self.label = " ".join(self.label.split()).replace("]", " ")
            self.href = self.href.strip()
            self.links.append((self.href, self.label))
            # Keep each button where it appeared in the surrounding text.
            self.parts.append(f" [{self.label}]({self.href}) ")
            self.href = None


def host_of(url):
    try:
        if url.lower().startswith("www."):
            url = "https://" + url
        parsed = urlsplit(url)
        return (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def in_domains(host, domains):
    host = host.lower().strip(".")
    for domain in domains:
        domain = domain.lower().strip(".")
        if domain and (host == domain or host.endswith("." + domain)):
            return True
    return False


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

ITEM = re.compile(r'\b(?:invoices?|statements?|payslips?|payroll|tax forms?|voicemails?|messages?|folders?|spreadsheets?|attachments?|parcels?|packages?|deliver(?:y|ies)|shipments?|refunds?|offers?|benefits?|quarantined emails?)\b', re.I)
NOTICE = re.compile(r'\b(?:shared|sent|received|pending|waiting|missed|on hold|failed|blocked|held|released|requires? (?:your )?(?:review|attention|approval)|invited|new|unread)\b', re.I)
ACTION = re.compile(r'\b(?:view|review|cancel|dispute|secure|check|download|retrieve|read|listen|track|unlock|restore|resolve|release|continue|collect|claim|approve|accept|reschedule|confirm|verify|validate|update|keep|visa|granska|hämta|bekräfta)\b', re.I)
LOSS = re.compile(r'\b(?:expir\w*|lock(?:ed)?|restricted|disabled|blocked|interrupted|limited|clos(?:ed|ure)|loss of access|shut down)\b', re.I)
SERVICE = re.compile(r'\b(?:mailbox|inbox|email|storage|access|subscription|membership|password|service|profile|identity)\b', re.I)
ADVICE = re.compile(r"\b(?:do not|don't|never|avoid (?:clicking|opening|following|sharing|sending)|beware|won't|will not|shouldn't|not required|no need to|mustn't|inte|aldrig|no (?:action|login|payment) (?:is )?(?:required|needed)|(?:phishing|scam) (?:example|simulation|training)|(?:scammers?|attackers?) (?:may|might|often|will))\b", re.I)
FOOTER = re.compile(r'\b(?:unsubscribe|privacy (?:policy|notice)|manage (?:your )?preferences|terms (?:of use|and conditions)|opt out|view (?:this )?(?:email )?in (?:a |your )?browser)\b', re.I)
# A change of payment destination can be implied without a URL or password.
REDIRECT = re.compile(
    r'\b(?:use|switch to|send|route|redirect|update|change|replace|pay into)\b'
    r'.{0,65}?\b(?:new|updated|different|revised|replacement)\s+'
    r'(?:(?:bank|payment|wire|account|banking)\s+)?(?:account|details|instructions|iban)\b', re.I)
FINANCE = re.compile(r'\b(?:bank|banking|transfer|payment|wire|invoice|payroll|iban|deposit|remittance)\b', re.I)
ALERT = re.compile(
    r"\b(?:(?:unusual|suspicious|unauthori[sz]ed|unrecogni[sz]ed|unexpected|new) "
    r"(?:sign[ -]?in|login|activity|device|transaction|purchase|charge)|"
    r"if (?:this )?(?:wasn't|was not) you|if you (?:did not|didn't) "
    r"(?:make|request|authori[sz]e|recogni[sz]e|initiate))\b", re.I)
TARGET = re.compile(r'\[([^\]\n]*)\]\((https?://[^\s)]+|www\.[^\s)]+)\)|' + URL.pattern, re.I)


def readable_parts(email):
    subject = email.get("subject", "")
    body = email.get("body", "")
    markup = email.get("html", "")
    markup = re.sub(r'(?is)<(script|style|blockquote|head)\b[^>]*>.*?</\1>', ' ', markup)
    parser = _HTMLLinks()
    parser.feed(markup)
    parser.close()
    parts = []
    for text in (subject, body, "".join(parser.parts)):
        text = unicodedata.normalize("NFKC", text).replace("’", "'")
        text = re.sub(r'[\u200b-\u200d\ufeff\u00ad]', '', text)
        text = re.split(r'(?im)^(?:On .{1,160} wrote:|--+ Original Message --+)\s*$', text)[0]
        text = re.sub(r'(?m)^[ \t]*>.*$', '', text)
        parts.append(text.strip())
    if not any(parts):
        raise ValueError("No readable subject or body")
    return parts


def text_signals(text, sent, hours, headline=None):
    signals = set()
    for line in clauses(text):
        if ADVICE.search(line):
            continue
        if ALERT.search(line):
            signals.add("activity_alert")
        if requests([line], CREDENTIAL):
            signals.add("credential_request")
        if requests([line], PAYMENT):
            signals.add("payment_request")
        if REDIRECT.search(line) and FINANCE.search(line):
            signals.add("payment_redirect")
        if urgent(line, sent, hours):
            signals.add("urgency")
        if present_unnegated([line], LOGIN) and not ALERT.search(line):
            signals.update(("login_prompt", "navigation_prompt"))
        if present_unnegated([line], ACTION) or present_unnegated([line], NAVIGATE):
            signals.add("navigation_prompt")
        if RESOURCE.search(line) or ITEM.search(line):
            signals.add("resource")
        if AVAILABLE.search(line) or NOTICE.search(line):
            signals.add("notice")
        if ACCOUNT.search(line) or SERVICE.search(line):
            signals.add("account")
        if ACCOUNT_ACTION.search(line) or re.search(r'\b(?:restore|unlock|resolve|keep|validate)\b', line, re.I):
            signals.add("change")
        if present_unnegated([line], CONSEQUENCE) or present_unnegated([line], LOSS):
            signals.add("loss")
        if OFFICIAL.search(line) and PORTAL.search(line):
            signals.add("portal_claim")
    if headline and signals & {"navigation_prompt", "resource", "account", "loss", "notice"}:
        signals.update(headline & {"resource", "account", "notice", "loss", "urgency", "activity_alert"})
    if {"resource", "notice"} <= signals:
        signals.add("resource_notice")
    if {"account", "change"} <= signals:
        signals.add("account_action")
    if {"account", "loss"} <= signals:
        signals.add("account_consequence")
    return signals


def extract_facts(email, urgency_hours=48, institution_domains=(), login_hosts=(), sender_roles=None):
    subject, body, visible = readable_parts(email)
    institution_domains = [d.lower().strip(".") for d in institution_domains]
    login_hosts = [d.lower().strip(".") for d in login_hosts]
    addresses = []
    for field in ("from", "reply_to"):
        value = email.get(field, "").strip()
        if "<" not in value and value.count("@") == 1:
            value = value.split()[-1]
        addresses.append(parseaddr(value)[1].lower())
    sender, reply = addresses
    sender_domain = sender.rsplit("@", 1)[-1] if "@" in sender else ""
    reply_domain = reply.rsplit("@", 1)[-1] if "@" in reply else ""
    role = (sender_roles or {}).get(sender, "unknown")
    try:
        sent = parsedate_to_datetime(email.get("date", ""))
        sent = sent.replace(tzinfo=sent.tzinfo or timezone.utc)
    except (TypeError, ValueError, IndexError):
        sent = None

    contexts = []
    observed = set()
    headline = text_signals(subject, sent, urgency_hours)
    for part in (subject, body, visible):
        for paragraph in re.split(r'\n\s*\n', part):
            text = " ".join(paragraph.split())
            for line in clauses(text):
                signals = text_signals(line, sent, urgency_hours)
                observed.update(signals)
                if signals & {"credential_request", "payment_request", "payment_redirect"}:
                    signals.update(headline & {"urgency"})
                    if reply_domain and sender_domain and reply_domain != sender_domain:
                        signals.add("reply_to_domain_difference")
                    contexts.append({"text": line, "host": "", "facts": sorted(signals)})

    links = {}
    single_button = len(list(TARGET.finditer(visible))) == 1
    for part in (subject, body, visible):
        start = 0
        for match in TARGET.finditer(part):
            before = part[start:match.start()]
            start = match.end()
            label = " ".join((match[1] or "").split())
            url = html.unescape(match[2] or match[0]).rstrip(".,;!?)")
            host = host_of(url)
            if not host:
                continue
            if url not in links or label:
                links[url] = {"url": url, "host": host, "label": label}
            parsed = urlsplit("https://" + url if url.lower().startswith("www.") else url)
            path = unquote(parsed.path)
            signals = {"link"}
            if LOGIN_PATH.search(path) or re.match(r'^(?:sso|login|signin|auth)\.', host):
                signals.add("login_path_hint")
            if parsed.scheme == "http":
                signals.add("http_link")
            if parsed.username is not None:
                signals.add("url_userinfo")
            try:
                ipaddress.ip_address(host)
                signals.add("ip_address_link")
            except ValueError:
                pass
            if re.fullmatch(r'(?:https?://)?[\w.-]+\.[a-z]{2,}(?:/\S*)?', label, re.I):
                shown = host_of(label if "://" in label else "https://" + label)
                if shown and shown != host:
                    signals.add("link_label_mismatch")
            if institution_domains and not in_domains(host, institution_domains) and host not in login_hosts:
                signals.add("outside_org_link")
            if login_hosts and host not in login_hosts:
                signals.add("outside_login_hosts")
            if sender_domain and not in_domains(host, [sender_domain]) and not in_domains(sender_domain, [host]):
                if host not in login_hosts and not in_domains(host, institution_domains):
                    signals.add("different_domain")
                if ("." + sender_domain + ".") in ("." + host):
                    signals.add("embedded_sender_domain")

            if single_button and part == visible and not before.strip() and body and not TARGET.search(body):
                # Some inputs supply the notice in plain text and just the button in HTML.
                before = body
            nearby = clauses(" ".join(before[-360:].split()))[-2:]
            prompt = " ".join(nearby + [label]).strip()
            last = " ".join(nearby[-1:] + [label])
            if not (FOOTER.search(last) or FOOTER.search(path) or ADVICE.search(last)):
                local = text_signals(prompt, sent, urgency_hours, headline)
                # Direct requests were handled once above, independently of any URL.
                signals.update(local - {"credential_request", "payment_request", "payment_redirect"})
            observed.update(signals)
            contexts.append({"text": prompt, "host": host, "url": url, "facts": sorted(signals)})

    flags = """link credential_request payment_request urgency login_prompt account_action
        portal_claim account_consequence resource_notice navigation_prompt outside_org_link
        outside_login_hosts link_label_mismatch url_userinfo ip_address_link http_link
        login_path_hint different_domain embedded_sender_domain payment_redirect activity_alert""".split()
    facts = {key: key in observed for key in flags}
    admin_claim = "account" in observed and bool(ADMIN.search(subject + " " + body + " " + visible))
    facts.update({
        "contexts": contexts, "links": list(links.values()), "single_link": len(links) == 1,
        "sender_domain": sender_domain, "sender_role": role, "admin_claim": admin_claim,
        "credential_urgency": any({"credential_request", "urgency"} <= set(c["facts"]) for c in contexts),
        "sender_role_conflict": role == "student" and admin_claim,
        "reply_to_domain_difference": bool(reply_domain and sender_domain and reply_domain != sender_domain),
        "trust_configured": bool(institution_domains and login_hosts),
    })
    return facts
