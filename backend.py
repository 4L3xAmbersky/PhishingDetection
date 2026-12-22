import html
import ipaddress
import json
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urlsplit

import idna
import tldextract   # pip install tldextract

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

    # TEMPORARY: remove once the parsed output has been checked.
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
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


# ===========================================================================
# Domain helpers: Public Suffix List based, no network access
# ===========================================================================
# New fact names. None are consumed by rules.py yet: agree names and meaning with the
# rules owner first. "heuristic_*" facts are similarity guesses, NOT structural findings.
PROPOSED_FACTS = {
    # sender (structural)
    "sender_address_invalid": "From header is present but is not a syntactically valid mailbox.",
    "reply_to_address_invalid": "Reply-To header is present but is not a syntactically valid mailbox.",
    "reply_to_registered_domain_difference": "Reply-To and From belong to different registrable domains "
                                              "(subdomain differences alone do not count).",
    "display_name_address_mismatch": "The display name shows an address/domain that differs from the real sender domain.",
    "sender_domain_deceptive_structure": "Sender domain mixes writing scripts within one label.",
    # sender authentication (only from Authentication-Results supplied by a TRUSTED receiving server)
    "sender_authenticated": "Trusted SPF/DKIM/DMARC results show the From identity passed authentication (aligned).",
    "sender_auth_failed": "A trusted SPF, DKIM or DMARC result is 'fail'.",
    "sender_dmarc_failed": "A trusted DMARC result is 'fail'.",
    "auth_results_identity_mismatch": "A trusted authentication result refers to a different domain than the From header.",
    # links (structural)
    "link_text_domain_mismatch": "Visible link text is a bare domain (no scheme) that differs from the real destination.",
    "link_deceptive_subdomain": "A TLD-like token or the sender's own domain appears inside the subdomain part of a link host.",
    "link_embedded_redirect": "A link carries another destination (different domain) in its query string or path.",
    "link_shortener": "A link uses a well-known URL-shortening service, hiding its final destination.",
    "link_nonstandard_port": "A link uses a port other than 80/443 (or an invalid port).",
    "link_unusual_structure": "A link host has very deep subdomains, many hyphens or an extreme length.",
    "link_mixed_script_host": "A link host mixes writing scripts within one label.",
    # heuristic similarity (true only for HIGH-confidence matches; weak evidence on its own)
    "heuristic_reply_to_lookalike": "Reply-To domain is a high-confidence lookalike of the From domain.",
    "heuristic_link_lookalike": "A link domain is a high-confidence lookalike of the sender (or configured institution) domain.",
}

# Offline: use the Public Suffix List snapshot bundled with tldextract (it may lag the live list).
# include_psl_private_domains=True treats e.g. github.io / blogspot.com as suffixes, so two different
# tenants (evil.github.io vs legit.github.io) are correctly different registrable domains.
_PSL = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)

TLD_TOKENS = {"com", "net", "org", "edu", "gov", "info", "biz", "io", "co"}
# TLDs recognised when looking for domains inside free text (display names, link text).
VISIBLE_TLDS = ("com", "net", "org", "edu", "gov", "info", "biz", "io", "co", "uk", "de", "se",
                "fr", "eu", "us", "ca", "au", "nl", "no", "dk", "fi", "ru", "cn", "jp")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
              "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "lnkd.in"}
REDIRECT_PARAMS = {"url", "u", "redirect", "redirect_url", "redirect_uri", "redir", "next", "goto",
                   "return", "return_url", "returnto", "continue", "dest", "destination",
                   "target", "link", "to", "r"}
DEEP_SUBDOMAINS = 4        # subdomain labels in front of the registrable domain
MANY_HYPHENS = 4
VERY_LONG_HOST = 50

IP_LIKE = re.compile(r'^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$', re.I)
DOMAIN_IN_TEXT = re.compile(r'\b(?:[a-z0-9-]+\.)+(?:' + "|".join(VISIBLE_TLDS) + r')\b', re.I)
BARE_DOMAIN = re.compile(r'([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:' + "|".join(VISIBLE_TLDS) + r'))(?:[/:?#]\S*)?', re.I)
DOMAIN_LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$')


def obs(code, level, detail, **extra):
    """One observation: {"code", "level", "detail", ...extra}.

    level: "indicator"  objective structural anomaly
           "heuristic"  similarity guess; carries "confidence", "mechanism", "compared"
           "note"       context that is often legitimate, or information that is missing"""
    return {"code": code, "level": level, "detail": detail, **extra}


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


def ip_kind(host):
    """"standard" for a normal IP literal, "obfuscated" for decimal/hex/octal tricks, else ""."""
    host = (host or "").strip("[]")
    try:
        ipaddress.ip_address(host)
        return "standard"
    except ValueError:
        return "obfuscated" if IP_LIKE.match(host) else ""


def to_ascii_host(domain):
    """IDNA (A-label) form, lower-case, or None when the name cannot be encoded."""
    try:
        return idna.encode(domain.strip("."), uts46=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError, ValueError):
        return None


def to_unicode_host(host):
    try:
        return idna.decode(host)
    except (idna.IDNAError, UnicodeError, ValueError):
        return host


@lru_cache(maxsize=2048)
def host_info(host):
    """Normalise a hostname and split it with the Public Suffix List.

    kind: "domain" | "ip" | "single_label" | "public_suffix" | "invalid".
    registered_domain is "" unless kind == "domain" (never a guess for IPs / invalid hosts).
    suffix_known is False when the TLD is not in the PSL (e.g. .example, .test); the registrable
    domain is then assumed to be the last two labels and comparisons should treat it as less certain."""
    raw = unicodedata.normalize("NFKC", (host or "").strip()).strip(".").lower()
    info = {"host": raw, "kind": "invalid", "ascii": "", "unicode": "", "subdomains": [], "name": "",
            "name_unicode": "", "suffix": "", "suffix_known": False, "registered_domain": ""}
    if not raw:
        return info
    if ip_kind(raw):
        return {**info, "kind": "ip", "ascii": raw.strip("[]"), "unicode": raw.strip("[]")}
    ascii_host = to_ascii_host(raw)
    labels = ascii_host.split(".") if ascii_host else []
    if (not ascii_host or len(ascii_host) > 253
            or not all(len(l) <= 63 and DOMAIN_LABEL.match(l) for l in labels)):
        return info
    info.update(ascii=ascii_host, unicode=to_unicode_host(ascii_host))
    if len(labels) == 1:
        return {**info, "kind": "single_label"}
    parts = _PSL(ascii_host)
    if parts.suffix and not parts.domain:
        return {**info, "kind": "public_suffix", "suffix": parts.suffix, "suffix_known": True}
    if parts.suffix:
        name, suffix, subs, known = parts.domain, parts.suffix, [l for l in parts.subdomain.split(".") if l], True
    else:                                   # unrecognised suffix: assume the last label is the TLD
        name, suffix, subs, known = labels[-2], labels[-1], labels[:-2], False
    return {**info, "kind": "domain", "subdomains": subs, "name": name, "name_unicode": to_unicode_host(name),
            "suffix": suffix, "suffix_known": known, "registered_domain": f"{name}.{suffix}"}


def split_host(host):
    """(subdomain_labels, registrable_domain); ([], "") when there is no registrable domain."""
    info = host_info(host)
    return info["subdomains"], info["registered_domain"]


def registered_domain(host):
    return host_info(host)["registered_domain"]


def domain_key(host):
    """Key for 'same site?' comparisons: the registrable domain, else the normalised host itself
    (IPs, invalid names, single labels), so two different IPs never compare equal."""
    info = host_info(host)
    return info["registered_domain"] or info["ascii"] or info["host"]


def _scripts(label):
    return {unicodedata.name(ch, "?").split()[0] for ch in label if ch.isalpha()}


def domain_structure(host, include_shape=True):
    """Structural observations about a hostname."""
    info = host_info(host)
    found = []
    if info["kind"] not in ("domain", "single_label", "public_suffix"):
        return found
    mixed = [lab for lab in info["unicode"].split(".") if len(_scripts(lab)) > 1]
    if mixed:
        found.append(obs("mixed_script_domain", "indicator",
                         f"Label '{mixed[0]}' mixes writing scripts, a common way to imitate another domain."))
    elif info["unicode"] != info["ascii"]:
        found.append(obs("internationalised_domain", "note",
                         f"Punycode host that displays as '{info['unicode']}' (often legitimate for non-English names)."))
    if include_shape:
        if len(info["subdomains"]) >= DEEP_SUBDOMAINS:
            found.append(obs("deep_subdomains", "note",
                             f"{len(info['subdomains'])} subdomain levels in front of the registrable domain."))
        if info["ascii"].count("-") >= MANY_HYPHENS:
            found.append(obs("excessive_hyphens", "note", f"Host contains {info['ascii'].count('-')} hyphens."))
        if len(info["ascii"]) > VERY_LONG_HOST:
            found.append(obs("very_long_host", "note", f"Host is {len(info['ascii'])} characters long."))
    return found


# ---- lookalike (similarity) detection --------------------------------------
# Small table of common Cyrillic/Greek letters that render like Latin ones. NOT the full
# Unicode confusables list (UTS #39); unusual homoglyphs will be missed.
_HOMOGLYPHS = {**{c: l for c, l in zip("асеорхуіјѕһԁӏ", "acepoxyijshdl")},
               **{c: l for c, l in zip("οαρνικτ", "oapvikt")}}
_DIGIT_LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "i": "l"})


def _fold(label):
    """Strip accents and map Cyrillic/Greek lookalikes to Latin."""
    label = unicodedata.normalize("NFKD", label.lower())
    return "".join(_HOMOGLYPHS.get(ch, ch) for ch in label if not unicodedata.combining(ch))


def _skeleton(label):
    return _fold(label).replace("rn", "m").replace("vv", "w").replace("-", "").translate(_DIGIT_LOOKALIKES)


def _edit_distance(a, b):
    """Optimal-string-alignment distance: insertion, deletion, substitution, adjacent transposition."""
    rows = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        rows[i][0] = i
    for j in range(len(b) + 1):
        rows[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            rows[i][j] = min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                rows[i][j] = min(rows[i][j], rows[i - 2][j - 2] + 1)
    return rows[-1][-1]


def _numbered_series(a, b):
    """True for names that differ only in digits (office1 / office2, tele2 / tele3)."""
    return len(a) == len(b) and all(x == y or (x.isdigit() and y.isdigit()) for x, y in zip(a, b))


_CAVEAT = "This is a similarity guess; unrelated organisations can have similar names."


def compare_domains(domain_a, domain_b):
    """Heuristic look-alike check between two registrable domains.

    Returns None, or {"domains", "mechanism", "confidence", "detail"}:
      character_substitution / homoglyph  names identical after folding look-alike characters (high)
      single_edit        one insertion, deletion, substitution or swap (low)
      different_suffix   same name under another suffix, e.g. example.com / example.net (low)
      embedded_name      one name is the other plus a hyphenated word (low)
      hyphenation        names equal apart from hyphens (low)
    Safeguards: compares registrable domains (never full hostnames); names under 5 characters are
    ignored (6 for single edits); numbered series are ignored; IPs/invalid hosts never match;
    confidence is capped at "low" when either suffix is not in the Public Suffix List."""
    a, b = host_info(domain_a), host_info(domain_b)
    if a["kind"] != "domain" or b["kind"] != "domain" or a["registered_domain"] == b["registered_domain"]:
        return None
    na, nb = a["name_unicode"], b["name_unicode"]
    pair = [a["registered_domain"], b["registered_domain"]]
    shown = [to_unicode_host(d) for d in pair]          # readable form for explanations
    capped = not (a["suffix_known"] and b["suffix_known"])

    def result(mechanism, confidence, why):
        confidence = "low" if capped else confidence
        note = " The suffix is not in the Public Suffix List, so confidence is reduced." if capped else ""
        return {"domains": pair, "domains_display": shown, "mechanism": mechanism, "confidence": confidence,
                "detail": f"{shown[0]} vs {shown[1]}: {why}. {_CAVEAT}{note}"}

    shortest = min(len(na), len(nb))
    same_suffix = a["suffix"] == b["suffix"]
    if same_suffix and shortest >= 5 and not _numbered_series(na, nb):
        if na.replace("-", "") == nb.replace("-", ""):
            return result("hyphenation", "low", "the names differ only by hyphens")
        if _skeleton(na) == _skeleton(nb):
            ascii_only = na.isascii() and nb.isascii()
            return result("character_substitution" if ascii_only else "homoglyph", "high",
                          "the names are identical once look-alike characters are folded together "
                          "(e.g. 0/o, 1/l, rn/m, or non-Latin letters)")
        if shortest >= 6 and _edit_distance(_fold(na), _fold(nb)) == 1:
            return result("single_edit", "low", "the names differ by a single character")
        short, long_ = sorted((na, nb), key=len)
        if len(short) >= 5 and (long_.startswith(short + "-") or long_.endswith("-" + short)
                                or f"-{short}-" in long_):
            return result("embedded_name", "low", f"one name is the other with an added word")
    if na == nb and not same_suffix and shortest >= 5:
        return result("different_suffix", "low", "the same name is registered under a different suffix")
    return None


# ===========================================================================
# Sender analysis
# ===========================================================================
SENDER_FACTS = ("sender_address_invalid", "reply_to_address_invalid",
                "reply_to_registered_domain_difference", "heuristic_reply_to_lookalike",
                "display_name_address_mismatch", "sender_domain_deceptive_structure")


def parse_mailbox(value):
    """Normalise a From/Reply-To header value into one mailbox description."""
    value = value or ""
    header = value
    simple = re.fullmatch(r'([^<>,@]+?)\s+([^\s<>,@]+@[^\s<>,@]+)', value.strip())
    if simple:
        header = f'{simple[1]} <{simple[2]}>'
    pairs = [(n, a) for n, a in getaddresses([header]) if n or a]
    name, address = pairs[0] if pairs else ("", "")
    address = address.strip().strip("<>").lower()
    local, _, domain = address.rpartition("@")
    domain = domain.strip(".")
    info = host_info(domain) if domain else host_info("")
    valid = (bool(local) and "@" in address and len(local) <= 64
             and not re.search(r'\s', local) and not local.startswith(".") and not local.endswith(".")
             and ".." not in local and info["kind"] == "domain")
    return {
        "present": bool(value.strip()),
        "raw": value,
        "display_name": name.strip(),
        "address": address,
        "local_part": local,
        "domain": domain,
        "domain_ascii": info["ascii"],
        "registered_domain": info["registered_domain"],
        "suffix_known": info["suffix_known"],
        "valid": valid,
        "address_count": len(pairs),
    }


def display_name_domains(name):
    """Domains/addresses written inside a display name (e.g. 'support@paypal.com')."""
    return list(dict.fromkeys(m.group().lower() for m in DOMAIN_IN_TEXT.finditer(name or "")))


def analyze_sender(email):
    """Objective indicators about From / Reply-To. Never judges the email itself, and never
    claims the sender is authentic: a valid address says nothing about who actually sent it
    (see analyze_authentication).

    Returns {"from", "reply_to", "reply_to_relation", "observations", "flags"}.
    Missing information is a note, never an inconsistency."""
    sender = parse_mailbox(email.get("from", ""))
    reply = parse_mailbox(email.get("reply_to", ""))
    flags = dict.fromkeys(SENDER_FACTS, False)
    notes = []

    if not sender["present"]:
        notes.append(obs("from_missing", "note", "No From header was found, so sender checks were skipped."))
    elif not sender["valid"]:
        flags["sender_address_invalid"] = True
        notes.append(obs("from_invalid", "indicator",
                         f"From address '{sender['address'] or sender['raw']}' is not a valid mailbox."))
    if sender["address_count"] > 1:
        notes.append(obs("multiple_from", "note",
                         f"The From header lists {sender['address_count']} addresses; only the first was analysed."))

    if sender["valid"]:
        for note in domain_structure(sender["domain_ascii"], include_shape=False):
            notes.append(note)
            if note["code"] == "mixed_script_domain":
                flags["sender_domain_deceptive_structure"] = True
        for shown in display_name_domains(sender["display_name"]):
            if domain_key(shown) != domain_key(sender["domain_ascii"]):
                flags["display_name_address_mismatch"] = True
                notes.append(obs("display_name_address_mismatch", "indicator",
                                 f"Display name '{sender['display_name']}' mentions {shown}, "
                                 f"but the message was sent from {sender['domain']}."))
                break
    elif sender["display_name"] and display_name_domains(sender["display_name"]):
        notes.append(obs("display_name_unverified", "note",
                         "The display name contains a domain, but the sender address could not be validated."))

    # Reply-To relation
    if not reply["present"]:
        relation = "absent"
    elif not reply["valid"]:
        relation = "indeterminate"
        flags["reply_to_address_invalid"] = True
        notes.append(obs("reply_to_invalid", "indicator",
                         f"Reply-To address '{reply['address'] or reply['raw']}' is not a valid mailbox."))
    elif not sender["valid"]:
        relation = "indeterminate"
    elif reply["address"] == sender["address"]:
        relation = "same_address"
    elif reply["domain_ascii"] == sender["domain_ascii"]:
        relation = "same_domain"
    elif reply["registered_domain"] == sender["registered_domain"]:
        relation = "same_registered_domain"
        notes.append(obs("reply_to_subdomain_difference", "note",
                         f"Reply-To ({reply['domain']}) and From ({sender['domain']}) are different hosts "
                         f"of the same registrable domain, which is usually legitimate."))
    else:
        relation = "different_domain"
        flags["reply_to_registered_domain_difference"] = True
        caveat = "" if sender["suffix_known"] and reply["suffix_known"] else \
            " (unrecognised suffix: registrable domain assumed to be the last two labels)"
        notes.append(obs("reply_to_different_domain", "indicator",
                         f"Replies would go to {reply['domain']} while the sender is {sender['domain']}"
                         f" (common for mailing services, but it redirects replies){caveat}."))
        similar = compare_domains(reply["registered_domain"], sender["registered_domain"])
        if similar:
            if similar["confidence"] == "high":
                flags["heuristic_reply_to_lookalike"] = True
            notes.append(obs("reply_to_lookalike", "heuristic", similar["detail"],
                             compared=similar["domains"], mechanism=similar["mechanism"],
                             confidence=similar["confidence"]))
    return {"from": sender, "reply_to": reply, "reply_to_relation": relation,
            "observations": notes, "flags": flags}


# ===========================================================================
# Sender authentication (SPF / DKIM / DMARC) from Authentication-Results
# ===========================================================================
AUTH_FACTS = ("sender_authenticated", "sender_auth_failed", "sender_dmarc_failed",
              "auth_results_identity_mismatch")
AUTH_METHODS = ("spf", "dkim", "dmarc")
_AUTH_IDENTITY_PROPS = {"spf": ("smtp.mailfrom", "smtp.helo"), "dkim": ("header.d", "header.i"),
                        "dmarc": ("header.from",)}


def extract_auth_headers(raw):
    """Every Authentication-Results header value of a raw message, topmost first.

    Kept separate from parse_email() so its six-field output stays unchanged; pass the result to
    extract_facts(auth_headers=...). Returns [] when there are none (e.g. pasted text)."""
    message = BytesParser(policy=policy.default).parsebytes(raw.encode("utf-8", "surrogateescape"))
    return [re.sub(r'\s+', ' ', str(value)).strip() for value in message.get_all("Authentication-Results", [])]


def parse_authentication_results(value):
    """Parse one RFC 8601 header value into {"authserv_id", "results": [...]}.

    Each result: {"method", "claimed" (raw value), "properties": {"header.d": "example.com", ...}}."""
    value = value or ""
    while True:                                        # drop (possibly nested) comments
        stripped = re.sub(r'\([^()]*\)', ' ', value)
        if stripped == value:
            break
        value = stripped
    segments = [s.strip() for s in value.split(";")]
    head = segments[0].split()
    parsed = {"authserv_id": head[0].lower() if head else "", "results": []}
    for segment in segments[1:]:
        match = re.match(r'([a-z0-9-]+)\s*=\s*([a-z]+)', segment, re.I)
        if not match:
            continue
        props = {k.lower(): v.strip('"').lower()
                 for k, v in re.findall(r'([a-z0-9-]+\.[a-z0-9-]+)\s*=\s*("[^"]*"|\S+)', segment[match.end():], re.I)}
        parsed["results"].append({"method": match.group(1).lower(), "claimed": match.group(2).lower(),
                                  "properties": props})
    return parsed


def _identity_domain(method, properties):
    for key in _AUTH_IDENTITY_PROPS.get(method, ()):
        if key in properties:
            return domain_key(properties[key].rpartition("@")[2])
    return ""


def analyze_authentication(auth_headers, sender, trusted_authserv_ids=()):
    """Report SPF/DKIM/DMARC outcomes without guessing.

    Statuses: "pass" / "fail" (only from a header whose authserv-id is in trusted_authserv_ids, i.e.
    added by YOUR receiving server), "untrusted" (a pass/fail claim whose origin cannot be verified;
    these headers are trivially forged), "unknown" (no usable information).
    Nothing here is inferred from how the address looks, and a missing header is NOT a negative:
    it only yields "unknown". The trust assumption is that the receiving server strips or renames
    pre-existing Authentication-Results headers that use its own authserv-id (RFC 8601, section 5)."""
    trusted_ids = {t.lower().strip() for t in trusted_authserv_ids if t}
    from_key = domain_key(sender["from"]["domain_ascii"]) if sender["from"]["valid"] else ""
    notes = []
    flags = dict.fromkeys(AUTH_FACTS, False)
    methods = {m: {"status": "unknown", "results": []} for m in AUTH_METHODS}
    mismatches = []

    parsed_headers = [parse_authentication_results(h) for h in (auth_headers or ())]
    for header in parsed_headers:
        trusted = header["authserv_id"] in trusted_ids
        for res in header["results"]:
            if res["method"] not in methods:
                continue
            claimed = res["claimed"] if res["claimed"] in ("pass", "fail") else "unknown"
            identity = _identity_domain(res["method"], res["properties"])
            entry = {"authserv_id": header["authserv_id"], "trusted": trusted, "raw": res["claimed"],
                     "claimed": claimed, "identity_domain": identity,
                     "aligned": bool(identity and from_key and identity == from_key),
                     "status": claimed if trusted and claimed != "unknown" else
                               "untrusted" if claimed != "unknown" else "unknown"}
            methods[res["method"]]["results"].append(entry)
            header_from = res["properties"].get("header.from")
            if header_from and from_key and domain_key(header_from.rpartition("@")[2]) != from_key:
                mismatches.append((entry, header_from))

    for name, method in methods.items():
        statuses = [r["status"] for r in method["results"]]
        method["status"] = ("pass" if "pass" in statuses else "fail" if "fail" in statuses else
                            "untrusted" if "untrusted" in statuses else "unknown")
        method["aligned"] = any(r["aligned"] and r["status"] == "pass" for r in method["results"])

    dmarc, spf, dkim = methods["dmarc"], methods["spf"], methods["dkim"]
    # A pass only authenticates the From identity when it refers to the From domain (alignment).
    if dmarc["aligned"] or spf["aligned"] or dkim["aligned"]:
        overall = "pass"
    elif any(m["status"] == "fail" for m in methods.values()):
        overall = "fail"
    elif any(m["status"] == "untrusted" for m in methods.values()):
        overall = "untrusted"
    else:
        overall = "unknown"

    flags["sender_authenticated"] = overall == "pass"
    flags["sender_auth_failed"] = any(m["status"] == "fail" for m in methods.values())
    flags["sender_dmarc_failed"] = dmarc["status"] == "fail"

    if not parsed_headers:
        notes.append(obs("auth_results_absent", "note",
                         "No Authentication-Results header is available (typical of exported or forwarded copies). "
                         "Sender authenticity could not be assessed; this is not evidence either way."))
    elif not any(r["trusted"] for m in methods.values() for r in m["results"]):
        claims = ", ".join(f"{n}={m['results'][0]['raw']}" for n, m in methods.items() if m["results"]) or "no SPF/DKIM/DMARC results"
        why = "no trusted receiving server was configured" if not trusted_ids else \
            "its authserv-id is not in the trusted list"
        notes.append(obs("auth_results_untrusted", "note",
                         f"Authentication-Results claims {claims}, but {why}. Such headers can be forged, "
                         f"so the claims are shown as untrusted and not used as evidence."))
    elif all(m["status"] == "unknown" for m in methods.values()):
        notes.append(obs("auth_results_inconclusive", "note",
                         "Authentication-Results is present but contains no usable SPF, DKIM or DMARC verdict "
                         "(none, neutral, softfail, errors or other methods only)."))
    for name, method in methods.items():
        trusted_results = [r for r in method["results"] if r["trusted"]]
        if method["status"] == "fail":
            notes.append(obs("auth_fail", "indicator",
                             f"{name.upper()} reported 'fail' (from trusted server "
                             f"{trusted_results[0]['authserv_id']})."))
        elif method["status"] == "pass" and trusted_results:
            aligned = "aligned with the From domain" if method["aligned"] else \
                "but not shown to be aligned with the From domain"
            notes.append(obs("auth_pass", "note", f"{name.upper()} passed ({aligned}), reported by a trusted server."))
    for entry, header_from in mismatches:
        if entry["trusted"]:
            flags["auth_results_identity_mismatch"] = True
        notes.append(obs("auth_identity_mismatch", "indicator" if entry["trusted"] else "note",
                         f"An authentication result refers to {header_from}, not the From domain "
                         f"({sender['from']['domain']})."
                         + ("" if entry["trusted"] else " (untrusted header)")))

    return {"headers_found": len(parsed_headers), "trusted_authserv_ids": sorted(trusted_ids),
            "methods": methods, "overall": overall,
            "from_identity": {"address": sender["from"]["address"],
                              "address_syntax_valid": sender["from"]["valid"],
                              "authenticated": overall},      # a valid address is NOT an authenticated one
            "observations": notes, "flags": flags}


# ===========================================================================
# Link extraction and analysis
# ===========================================================================
LINK_FACTS = ("link_text_domain_mismatch", "link_deceptive_subdomain", "link_embedded_redirect",
              "link_shortener", "link_nonstandard_port", "link_unusual_structure",
              "link_mixed_script_host", "heuristic_link_lookalike")


def extract_links(text):
    """Every URL in plain text, HTML anchors and Markdown links.

    Returns [{"url", "host", "label", "sources"}], de-duplicated by URL. `sources` lists where it
    was seen: "html_anchor", "markdown", "text". Only visible links count: URLs that appear
    solely inside HTML attributes (tracking pixels, image sources) are ignored."""
    text = clean_html(text)
    parser = _HTMLLinks()
    parser.feed(text)
    markdown = r'\[([^\]]+)\]\((https?://[^\s)]+)\)'
    candidates = [(url, label, "html_anchor") for url, label in parser.links]
    candidates += [(url, label, "markdown") for label, url in re.findall(markdown, text, re.I)]

    plain = re.sub(r'(?is)<a\b[^>]*>.*?</a\s*>', " ", text)
    plain = re.sub(markdown, " ", plain, flags=re.I)
    # Drop real tags (and their attributes) but keep autolinks such as <https://example.com>.
    plain = re.sub(r'<(?!https?://|www\.)/?[a-zA-Z][^>]*>', " ", plain)
    candidates += [(match.group(), "", "text") for match in URL.finditer(plain)]

    links = {}
    for url, label, source in candidates:
        url = html.unescape(url).strip().rstrip(".,;!?)")
        host = host_of(url)
        if not host or not url.lower().startswith(("http://", "https://", "www.")):
            continue
        entry = links.setdefault(url, {"url": url, "host": host, "label": "", "sources": []})
        if label and not entry["label"]:
            entry["label"] = label
        if source not in entry["sources"]:
            entry["sources"].append(source)
    return list(links.values())


def _visible_host(label):
    """(host, had_scheme_or_www) for link text that is itself a URL or bare domain, else ("", False)."""
    text = (label or "").strip()
    if not text or len(text) > 200:
        return "", False
    if re.match(r'^(?:https?://|www\.)', text, re.I):
        return host_of(text.split()[0]), True
    match = BARE_DOMAIN.fullmatch(text)
    if match:
        return host_of("https://" + match.group(1)), False
    if re.fullmatch(r'[\w.-]+\.[a-z]{2,}(?:/\S*)?', text, re.I):
        return host_of("https://" + text), False
    return "", False


def _redirect_targets(parsed):
    """Other destinations carried inside the URL itself (no request is ever made)."""
    found = []
    for key, value in parse_qsl(parsed.query):
        value = value.strip()
        if key.lower() in REDIRECT_PARAMS and re.match(r'(?:https?:)?//|www\.', value, re.I):
            target = ("https:" + value) if value.startswith("//") else value
            found.append((f"query parameter '{key}'", target, host_of(target)))
    match = re.search(r'/(https?:/{1,2}[^/\s?#]+)', unquote(parsed.path), re.I)
    if match:
        target = re.sub(r'^(https?:)/+', r'\1//', match.group(1), flags=re.I)
        found.append(("the URL path", target, host_of(target)))
    return [item for item in found if item[2]]


def analyze_link(link, reference_domains=()):
    """Enrich one extracted link with parsed parts and per-link observations.

    reference_domains: registrable domains (sender, optionally institution) used to spot lookalikes
    and the sender's name being used as a subdomain. Not required."""
    url, host, label = link["url"], link["host"], link.get("label", "")
    inferred = url.lower().startswith("www.")
    parsed = urlsplit("https://" + url if inferred else url)
    info = host_info(host)
    subdomains, registered = info["subdomains"], info["registered_domain"]
    key = domain_key(host)
    notes, flags = [], dict.fromkeys(LINK_FACTS, False)
    flags.update(label_mismatch=False, userinfo=False, ip_address=False, http=False, login_path=False)

    # --- destination host
    kind = ip_kind(host)
    if kind:
        flags["ip_address"] = True
        notes.append(obs("ip_address_host", "indicator",
                         "Destination is " + ("an obfuscated numeric address." if kind == "obfuscated"
                                              else "a raw IP address instead of a domain name.")))
    elif info["kind"] == "invalid":
        notes.append(obs("invalid_host", "note", f"'{host}' is not a valid hostname; domain checks were skipped."))
    elif info["kind"] == "domain" and not info["suffix_known"]:
        notes.append(obs("unknown_suffix", "note",
                         f".{info['suffix']} is not in the Public Suffix List; the registrable domain is "
                         f"assumed to be {registered}."))

    # --- connection
    if parsed.scheme.lower() == "http":
        flags["http"] = True
        notes.append(obs("insecure_http", "indicator", "Link uses unencrypted HTTP."))
    try:
        port = parsed.port
    except ValueError:
        port = None
        flags["link_nonstandard_port"] = True
        notes.append(obs("invalid_port", "indicator", "Link contains an invalid port number."))
    if port is not None and port not in (80, 443):
        flags["link_nonstandard_port"] = True
        notes.append(obs("nonstandard_port", "note", f"Link uses port {port}."))

    # --- embedded credentials / userinfo trick
    if parsed.username is not None:
        flags["userinfo"] = True
        user = parsed.username
        resembles = bool(DOMAIN_IN_TEXT.search(user))
        notes.append(obs("embedded_credentials", "indicator",
                         f"URL contains user-info '{user}@' before the real host {host}"
                         + (f"; the text before '@' looks like a website ({user})." if resembles else ".")))

    # --- visible text versus real destination
    shown_host, prefixed = _visible_host(label)
    if shown_host:
        if domain_key(shown_host) != key:
            flags["label_mismatch" if prefixed else "link_text_domain_mismatch"] = True
            notes.append(obs("label_mismatch", "indicator",
                             f"Link text shows {shown_host} but the link actually goes to {host}."))
        elif shown_host != host:
            notes.append(obs("label_host_differs", "note",
                             f"Link text shows {shown_host}; destination is {host} (same registrable domain)."))

    # --- subdomain tricks (structural) and lookalikes (heuristic)
    if info["kind"] == "domain":
        deceptive = [lab for i, lab in enumerate(subdomains) if i > 0 and lab in TLD_TOKENS]
        if deceptive:
            flags["link_deceptive_subdomain"] = True
            notes.append(obs("deceptive_subdomain", "indicator",
                             f"Host '{host}' puts '{'.'.join(subdomains)}' in front of {registered}, "
                             f"which can make it look like a different site."))
        sub_text = "." + ".".join(subdomains) + "."
        for ref in dict.fromkeys(reference_domains):
            ref = registered_domain(ref)
            if not ref or ref == registered:
                continue
            if f".{ref}." in sub_text:
                flags["link_deceptive_subdomain"] = True
                notes.append(obs("reference_domain_in_subdomain", "indicator",
                                 f"{ref} appears only as a subdomain of {registered}; the link is not hosted by {ref}."))
                continue
            similar = compare_domains(registered, ref)
            if similar:
                if similar["confidence"] == "high":
                    flags["heuristic_link_lookalike"] = True
                notes.append(obs("lookalike_domain", "heuristic", similar["detail"],
                                 compared=similar["domains"], mechanism=similar["mechanism"],
                                 confidence=similar["confidence"]))

    # --- unusual structure / IDN
    for note in domain_structure(host):
        notes.append(note)
        if note["code"] == "mixed_script_domain":
            flags["link_mixed_script_host"] = True
        elif note["code"] in ("deep_subdomains", "excessive_hyphens", "very_long_host"):
            flags["link_unusual_structure"] = True

    # --- hidden destinations
    if registered in SHORTENERS or host in SHORTENERS:
        flags["link_shortener"] = True
        notes.append(obs("url_shortener", "note", f"{host} is a URL-shortening service; the final destination "
                                                  f"is not visible (no request was made to resolve it)."))
    for where, target, target_host in _redirect_targets(parsed):
        if domain_key(target_host) != key:
            flags["link_embedded_redirect"] = True
            notes.append(obs("embedded_redirect", "note",
                             f"Via {where} this link carries another destination: {target_host}."))

    # --- login-like path
    if LOGIN_PATH.search(unquote(parsed.path)) or re.match(r'^(?:sso|login|signin|auth)\.', host):
        flags["login_path"] = True
        notes.append(obs("login_like_path", "note", "The path looks like a login/sign-in page."))

    return {**link, "scheme": parsed.scheme.lower(), "scheme_inferred": inferred, "port": port,
            "registered_domain": registered, "subdomains": subdomains, "suffix_known": info["suffix_known"],
            "observations": notes, "flags": flags}


def analyze_links(links, reference_domains=()):
    return [analyze_link(link, reference_domains) for link in links]


# ===========================================================================
# Fact extraction (coordinates the analyses; does not classify the email)
# ===========================================================================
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


def extract_facts(email, urgency_hours=48, institution_domains=(), login_hosts=(), sender_roles=None,
                  auth_headers=(), trusted_authserv_ids=()):
    """auth_headers: Authentication-Results values (see extract_auth_headers); trusted_authserv_ids:
    authserv-ids of YOUR receiving mail server. Without both, authentication stays "unknown"/"untrusted"."""
    subject, body, visible = readable_parts(email)
    institution_domains = [d.lower().strip(".") for d in institution_domains]
    login_hosts = [d.lower().strip(".") for d in login_hosts]

    sender = analyze_sender(email)
    authentication = analyze_authentication(auth_headers, sender, trusted_authserv_ids)
    sender_address = sender["from"]["address"]
    sender_domain = sender["from"]["domain"]
    role = (sender_roles or {}).get(sender_address, "unknown")
    reply_difference = sender["flags"]["reply_to_registered_domain_difference"]
    reference = [d for d in [sender["from"]["registered_domain"]] + institution_domains if d]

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
                    if reply_difference:
                        signals.add("reply_to_domain_difference")
                    contexts.append({"text": line, "host": "", "facts": sorted(signals)})

    links = {}
    single_button = len(list(TARGET.finditer(visible))) == 1
    for part, origin in ((subject, "text"), (body, "text"), (visible, "html")):
        start = 0
        for match in TARGET.finditer(part):
            before = part[start:match.start()]
            start = match.end()
            label = " ".join((match[1] or "").split())
            url = html.unescape(match[2] or match[0]).rstrip(".,;!?)")
            host = host_of(url)
            if not host:
                continue
            source_type = ("html_anchor" if origin == "html" else "markdown") if match[2] else "text"
            link = analyze_link({"url": url, "host": host, "label": label,
                                 "sources": [source_type]}, reference)
            path = unquote(urlsplit("https://" + url if url.lower().startswith("www.") else url).path)

            signals = {"link"}
            signals.update(name for name, value in link["flags"].items() if value)
            for original, contextual in (
                ("label_mismatch", "link_label_mismatch"),
                ("link_text_domain_mismatch", "link_label_mismatch"),
                ("userinfo", "url_userinfo"),
                ("ip_address", "ip_address_link"),
                ("http", "http_link"),
                ("login_path", "login_path_hint"),
            ):
                if link["flags"][original]:
                    signals.add(contextual)

            if institution_domains and not in_domains(host, institution_domains) and host not in login_hosts:
                signals.add("outside_org_link")
            if login_hosts and host not in login_hosts:
                signals.add("outside_login_hosts")
            if sender["from"]["valid"] and domain_key(host) != domain_key(sender_domain):
                if host not in login_hosts and not in_domains(host, institution_domains):
                    signals.add("different_domain")
                if ("." + sender_domain + ".") in ("." + host):
                    signals.add("embedded_sender_domain")

            if url not in links:
                links[url] = link
            else:
                entry = links[url]
                if label and not entry["label"]:
                    entry["label"] = label
                if source_type not in entry["sources"]:
                    entry["sources"].append(source_type)
                for flag, value in link["flags"].items():
                    entry["flags"][flag] |= value
                for note in link["observations"]:
                    if note not in entry["observations"]:
                        entry["observations"].append(note)

            if single_button and origin == "html" and not before.strip() and body and not TARGET.search(body):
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
        "reply_to_domain_difference": reply_difference,
        "trust_configured": bool(institution_domains and login_hosts),
    })
    facts.update(sender["flags"])
    facts.update(authentication["flags"])
    facts.update({name: name in observed for name in LINK_FACTS})
    facts["sender"] = sender
    facts["authentication"] = authentication
    return facts
