import ipaddress
import re
import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk, filedialog
from urllib.parse import urlsplit

from backend import parse_email, extract_facts, host_of, in_domains
from rules import infer, RULES

INSTITUTION_DOMAINS = ()       # e.g. ("university.example",)
APPROVED_LOGIN_HOSTS = ()      # e.g. ("login.university.example",)
SENDER_ROLES = {}              # e.g. {"known-student@university.example": "student"}

THEME = "dark"                 # "dark" or "light"

#  theme
THEMES = {
    "dark": dict(bg="#24272e", panel="#2d3139", panel2="#363b45", inset="#1e2126",
                 border="#434956", text="#eceef2", muted="#98a0af",
                 primary="#6c8cff", primary_h="#8aa3ff", on_primary="#0f1424"),
    "light": dict(bg="#e4e6ea", panel="#f1f2f5", panel2="#ffffff", inset="#ffffff",
                  border="#c9cdd6", text="#1f232b", muted="#667085",
                  primary="#4263eb", primary_h="#3451c7", on_primary="#ffffff"),
}
P = THEMES[THEME]

BAD, WARN, GOOD, INFO_BLUE, GREY = "#f0524f", "#f5a524", "#3fb27f", "#4c9aff", "#8b93a5"
DARK_TEXT = "#14171c"

# Overall verdict levels, driven by the rule levels the engine produced.
# Deliberately no green: "no rule fired" is NOT "verified safe".
LEVELS = {
    "idle":    (GREY, "●"),
    "ok":      ("#e6f6ec", "#05683a", "#17b26a", "✔"),
    "review":  (WARN, "⚠"),
    "observe": (INFO_BLUE, "ℹ"),
    "none":    (GREY, "○"),
    "error":   (BAD, "✖"),
}
RULE_COLORS = {"CHECK": WARN, "INFO": INFO_BLUE}
PREREQ = {name: prereqs for name, prereqs, _, _ in RULES}


def blend(a, b, t):
    """Mix hex colour a towards b by t (0..1)."""
    ca = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    cb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(round(x + (y - x) * t) for x, y in zip(ca, cb))


def humanize(name):
    return name.replace("_", " ")


#  root + fonts
root = tk.Tk()
root.title("Email Rule Checker")
root.geometry("1180x760")
root.minsize(1000, 640)
root.configure(bg=P["bg"])


def pick(candidates):
    available = set(tkfont.families())
    for name in candidates:
        if name in available:
            return name
    return tkfont.nametofont("TkDefaultFont").actual("family")


UI = pick(["Inter", "SF Pro Text", "Helvetica Neue", "Roboto", "Noto Sans",
           "Cantarell", "Ubuntu", "DejaVu Sans", "Arial"])
MONO = pick(["JetBrains Mono", "Fira Code", "SF Mono", "Cascadia Mono", "Menlo",
             "Source Code Pro", "DejaVu Sans Mono", "Consolas", "Courier New"])


def F(size, weight="normal"):
    return (UI, size, weight)


def FM(size=10):
    return (MONO, size)


#  widgets
class Btn(tk.Label):
    """Flat button with hover state."""

    def __init__(self, parent, text, command, primary=False):
        bg = P["primary"] if primary else P["panel2"]
        fg = P["on_primary"] if primary else P["text"]
        hover = P["primary_h"] if primary else blend(P["panel2"], P["text"], 0.12)
        super().__init__(parent, text=text, bg=bg, fg=fg, font=F(10, "bold"),
                         padx=20, pady=10, cursor="hand2")
        self.bind("<Enter>", lambda e: self.config(bg=hover))
        self.bind("<Leave>", lambda e: self.config(bg=bg))
        self.bind("<Button-1>", lambda e: command())


class ScrollFrame(tk.Frame):
    """Vertically scrollable container; wraps registered labels to its width."""

    def __init__(self, parent, bg):
        super().__init__(parent, bg=bg)
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview,
                            style="Flat.Vertical.TScrollbar")
        self.canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.win = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.wrap = []
        self.inner.bind("<Configure>", lambda e: self.canvas.configure(
            scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", self._resize)
        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            root.bind_all(seq, self._wheel, add="+")

    def _resize(self, event):
        self.canvas.itemconfigure(self.win, width=event.width)
        for label, offset in self.wrap:
            label.config(wraplength=max(140, event.width - offset))

    def add_wrap(self, label, offset):
        label.config(wraplength=max(140, self.canvas.winfo_width() - offset))
        self.wrap.append((label, offset))

    def clear(self):
        for child in self.inner.winfo_children():
            child.destroy()
        self.wrap = []
        self.canvas.yview_moveto(0)

    def _wheel(self, event):
        w = root.winfo_containing(event.x_root, event.y_root)
        while w is not None:
            if w is self:
                break
            w = w.master
        else:
            return
        if self.canvas.yview() == (0.0, 1.0):
            return
        if event.num == 4 or event.delta > 0:
            self.canvas.yview_scroll(-2, "units")
        else:
            self.canvas.yview_scroll(2, "units")


def chip(parent, text, bg, fg=DARK_TEXT):
    return tk.Label(parent, text=text, bg=bg, fg=fg, font=F(8, "bold"), padx=8, pady=2)


def accent_card(parent, accent):
    card = tk.Frame(parent, bg=P["panel2"])
    tk.Frame(card, bg=accent, width=5).pack(side="left", fill="y")
    body = tk.Frame(card, bg=P["panel2"])
    body.pack(side="left", fill="both", expand=True, padx=14, pady=11)
    return card, body


def section_label(parent, text, pady=(0, 6)):
    tk.Label(parent, text=text.upper(), font=F(8, "bold"), fg=P["muted"],
             bg=P["bg"]).pack(anchor="w", pady=pady)


def empty_state(sf, message):
    sf.clear()
    lbl = tk.Label(sf.inner, text=message, font=F(10), fg=P["muted"], bg=P["panel"],
                   justify="left", anchor="w")
    lbl.pack(fill="x", padx=18, pady=18)
    sf.add_wrap(lbl, 60)


#  renderers
def render_rules(rule_strings):
    if not rule_strings:
        empty_state(rules_sf, "No rule fired.\n\nThat only means none of the configured "
                              "patterns matched. It does not mean the email is safe.")
        return
    parsed = []
    for s in rule_strings:
        m = re.match(r"\[(\w+)\]\s+(\w+):\s*(.*)", s, re.S)
        parsed.append(m.groups() if m else ("INFO", "rule", s))
    parsed.sort(key=lambda p: p[0] != "CHECK")          # CHECK first, stable otherwise
    rules_sf.clear()
    for level, name, text in parsed:
        color = RULE_COLORS.get(level, GREY)
        card, body = accent_card(rules_sf.inner, color)
        card.pack(fill="x", padx=14, pady=(12, 0))
        head = tk.Frame(body, bg=P["panel2"])
        head.pack(fill="x")
        chip(head, level, color).pack(side="left")
        tk.Label(head, text=humanize(name).capitalize(), font=F(11, "bold"),
                 fg=P["text"], bg=P["panel2"]).pack(side="left", padx=10)
        lbl = tk.Label(body, text=text, font=F(10), fg=P["text"], bg=P["panel2"],
                       justify="left", anchor="w")
        lbl.pack(fill="x", pady=(7, 0))
        rules_sf.add_wrap(lbl, 90)
        prereqs = PREREQ.get(name)
        if prereqs:
            row = tk.Frame(body, bg=P["panel2"])
            row.pack(anchor="w", pady=(9, 0))
            tk.Label(row, text="Based on", font=F(8), fg=P["muted"],
                     bg=P["panel2"]).pack(side="left", padx=(0, 8))
            for pre in sorted(prereqs):
                chip(row, humanize(pre), blend(P["panel2"], P["text"], 0.14),
                     P["text"]).pack(side="left", padx=(0, 5))
    tk.Frame(rules_sf.inner, height=14, bg=P["panel"]).pack()


def link_flags(link, org_domains, login_hosts):
    url, host = link["url"], link["host"]
    flags = []
    parsed = urlsplit(url if not url.lower().startswith("www.") else "https://" + url)
    if parsed.username is not None:
        flags.append(("contains user-info (@)", BAD))
    label = link["label"].strip()
    if re.match(r"^(?:https?://|www\.)", label, re.I):
        shown = host_of(label)
        if shown and not in_domains(host, [shown]):
            flags.append((f"label shows {shown}", BAD))
    try:
        ipaddress.ip_address(host)
        flags.append(("IP-address host", WARN))
    except ValueError:
        pass
    if parsed.scheme.lower() == "http":
        flags.append(("plain HTTP", WARN))
    if host in login_hosts:
        flags.append(("approved login host", GOOD))
    elif in_domains(host, org_domains):
        flags.append(("institution domain", GOOD))
    elif org_domains or login_hosts:
        flags.append(("not on trusted lists", WARN))
    return flags


def render_links(links, org_domains, login_hosts):
    if not links:
        empty_state(links_sf, "No links found in this message.")
        return
    links_sf.clear()
    for link in links:
        flags = link_flags(link, org_domains, login_hosts)
        colors = {c for _, c in flags}
        accent = BAD if BAD in colors else WARN if WARN in colors else GOOD if GOOD in colors else GREY
        card, body = accent_card(links_sf.inner, accent)
        card.pack(fill="x", padx=14, pady=(12, 0))
        url = tk.Label(body, text=link["url"], font=FM(10), fg=P["text"], bg=P["panel2"],
                       justify="left", anchor="w")
        url.pack(fill="x")
        links_sf.add_wrap(url, 90)
        meta = "host: " + link["host"] + (f"   ·   label: {link['label']}" if link["label"] else "")
        tk.Label(body, text=meta, font=F(9), fg=P["muted"], bg=P["panel2"],
                 anchor="w").pack(fill="x", pady=(3, 0))
        if flags:
            row = tk.Frame(body, bg=P["panel2"])
            row.pack(anchor="w", pady=(8, 0))
            for text, color in flags:
                chip(row, text, color).pack(side="left", padx=(0, 5))
    tk.Frame(links_sf.inner, height=14, bg=P["panel"]).pack()


def render_facts(facts):
    bools = [(k, v) for k, v in facts.items() if isinstance(v, bool)]
    seen = sorted(k for k, v in bools if v)
    unseen = sorted(k for k, v in bools if not v)
    facts_sf.clear()

    def block(title, keys, active):
        tk.Label(facts_sf.inner, text=f"{title} ({len(keys)})".upper(), font=F(8, "bold"),
                 fg=P["muted"], bg=P["panel"]).pack(anchor="w", padx=18, pady=(14, 4))
        for key in keys:
            row = tk.Frame(facts_sf.inner, bg=P["panel"])
            row.pack(fill="x", padx=18, pady=1)
            tk.Label(row, text="●" if active else "○", font=F(9),
                     fg=P["primary"] if active else P["border"], bg=P["panel"]).pack(side="left")
            tk.Label(row, text=humanize(key), font=F(10, "bold" if active else "normal"),
                     fg=P["text"] if active else P["muted"], bg=P["panel"]).pack(side="left", padx=8)

    block("Observed", seen, True)
    block("Not observed", unseen, False)
    tk.Frame(facts_sf.inner, height=14, bg=P["panel"]).pack()


#  actions
def set_status(level, title, sub="", note=""):
    accent, icon = LEVELS[level]
    tint = blend(P["panel"], accent, 0.16)
    for w in (banner, banner_in, icon_lbl, text_col, title_lbl, note_lbl, sub_lbl):
        w.config(bg=tint)
    banner.config(highlightbackground=blend(P["border"], accent, 0.4))
    strip.config(bg=accent)
    icon_lbl.config(text=icon, fg=accent)
    title_lbl.config(text=title, fg=P["text"])
    note_lbl.config(text=note, fg=accent)
    sub_lbl.config(text=sub, fg=P["muted"])


def set_summary(values, trust_ok=None):
    for key, lbl in summary_vals.items():
        lbl.config(text=values.get(key) or "—", fg=P["text"])
    if trust_ok is False:
        summary_vals["Trust lists"].config(
            text="Not configured — trust-dependent rules cannot fire", fg=WARN)
    elif trust_ok:
        summary_vals["Trust lists"].config(text="Configured", fg=GOOD)


def set_tab_counts(rules_n, links_n, facts_n):
    tab_labels["rules"].config(text=f"Rules  {rules_n}")
    tab_labels["links"].config(text=f"Links  {links_n}")
    tab_labels["facts"].config(text=f"Facts  {facts_n}")


def reset_results():
    set_summary({})
    set_tab_counts(0, 0, 0)
    empty_state(rules_sf, "Rules that fire will appear here, with the facts that triggered them.")
    empty_state(links_sf, "Links found in the message will appear here.")
    empty_state(facts_sf, "Observed and not-observed facts will appear here.")


def analyze(event=None):
    raw = source.get("1.0", "end-1c")
    if not raw.strip():
        set_status("error", "Nothing to analyze", "Paste a raw .eml message or open an .eml file.")
        return "break"
    org_domains = tuple(d.strip() for d in org_entry.get().split(",") if d.strip())
    login_hosts = tuple(d.strip() for d in login_entry.get().split(",") if d.strip())
    try:
        email = parse_email(raw)
        facts = extract_facts(email, institution_domains=org_domains,
                              login_hosts=login_hosts, sender_roles=SENDER_ROLES)
        status, rules = infer(facts)
    except Exception as exc:
        reset_results()
        set_status("error", "Analysis failed", str(exc))
        return "break"

    n_check = sum(r.startswith("[CHECK]") for r in rules)
    n_info = len(rules) - n_check
    level = "review" if n_check else "observe" if rules else "none"

    paren = re.search(r"\((.*)\)\s*$", status)
    title = re.sub(r"\s*\(.*\)\s*$", "", status)
    note = ""
    if paren:
        note = "Provisional wording" if paren.group(1).lower() == "placeholder" \
            else paren.group(1).capitalize()
    sub = f"{n_check} CHECK  ·  {n_info} INFO  ·  {len(facts['links'])} link(s)"
    set_status(level, title, sub, note)

    set_summary({
        "From": email["from"],
        "Reply-To": email["reply_to"],
        "Subject": email["subject"],
        "Sender domain": facts["sender_domain"] or "(unknown)",
        "Sender role": facts["sender_role"],
    }, trust_ok=facts["trust_configured"])

    bools = [k for k, v in facts.items() if isinstance(v, bool) and v]
    set_tab_counts(len(rules), len(facts["links"]), len(bools))
    render_rules(rules)
    render_links(facts["links"], org_domains, login_hosts)
    render_facts(facts)
    show_tab("rules")
    return "break"


def clear_all():
    source.delete("1.0", "end")
    set_status("idle", "Ready", "Paste a raw .eml message and press Analyze.")
    reset_results()


def open_file():
    path = filedialog.askopenfilename(
        title="Open email", filetypes=[("Email", "*.eml"), ("All files", "*.*")])
    if not path:
        return
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        source.delete("1.0", "end")
        source.insert("1.0", fh.read())
    analyze()


#  styling
style = ttk.Style(root)
style.theme_use("clam")
style.layout("Flat.Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {
    "sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
style.configure("Flat.Vertical.TScrollbar", background=P["border"], troughcolor=P["panel"],
                bordercolor=P["panel"], lightcolor=P["border"], darkcolor=P["border"],
                relief="flat", width=9)
style.map("Flat.Vertical.TScrollbar", background=[("active", P["muted"])])

#  layout
root.columnconfigure(0, weight=1)
root.rowconfigure(1, weight=1)

header = tk.Frame(root, bg=P["bg"])
header.grid(row=0, column=0, sticky="ew", padx=26, pady=(20, 12))
tk.Label(header, text="Email Rule Checker", font=F(18, "bold"), fg=P["text"],
         bg=P["bg"]).pack(side="left")
pill = tk.Label(header, text="EVIDENCE ONLY", font=F(8, "bold"), fg=P["on_primary"],
                bg=P["primary"], padx=9, pady=3)
pill.pack(side="left", padx=14, pady=(4, 0))

body = tk.Frame(root, bg=P["bg"])
body.grid(row=1, column=0, sticky="nsew", padx=26)
body.rowconfigure(0, weight=1)
body.columnconfigure(0, weight=1, uniform="cols")
body.columnconfigure(1, weight=1, uniform="cols")

# ---- left column
left = tk.Frame(body, bg=P["bg"])
left.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
section_label(left, "Email source")
src_wrap = tk.Frame(left, bg=P["inset"], highlightthickness=1,
                    highlightbackground=P["border"], highlightcolor=P["primary"])
src_wrap.pack(fill="both", expand=True)
source = tk.Text(src_wrap, wrap="word", relief="flat", bd=0, padx=14, pady=12, bg=P["inset"],
                 fg=P["text"], insertbackground=P["text"], font=FM(10), height=8,
                 selectbackground=blend(P["inset"], P["primary"], 0.5), undo=True)
src_bar = ttk.Scrollbar(src_wrap, orient="vertical", command=source.yview,
                        style="Flat.Vertical.TScrollbar")
source.configure(yscrollcommand=src_bar.set)
src_bar.pack(side="right", fill="y")
source.pack(side="left", fill="both", expand=True)

section_label(left, "Trust context (optional)", pady=(16, 6))
ctx = tk.Frame(left, bg=P["panel"], padx=16, pady=14)
ctx.pack(fill="x")


def labeled_entry(parent, title, hint, initial):
    tk.Label(parent, text=title, font=F(10, "bold"), fg=P["text"], bg=P["panel"]).pack(anchor="w")
    tk.Label(parent, text=hint, font=F(9), fg=P["muted"], bg=P["panel"]).pack(anchor="w", pady=(0, 4))
    entry = tk.Entry(parent, relief="flat", bd=0, bg=P["inset"], fg=P["text"], font=F(10),
                     insertbackground=P["text"], highlightthickness=1,
                     highlightbackground=P["border"], highlightcolor=P["primary"])
    entry.insert(0, ", ".join(initial))
    entry.pack(fill="x", ipady=7)
    return entry


org_entry = labeled_entry(ctx, "Verified institution domains",
                          "Comma-separated, e.g. university.example", INSTITUTION_DOMAINS)
tk.Frame(ctx, height=10, bg=P["panel"]).pack()
login_entry = labeled_entry(ctx, "Approved login hosts",
                            "Comma-separated, e.g. login.university.example", APPROVED_LOGIN_HOSTS)

btns = tk.Frame(left, bg=P["bg"])
btns.pack(fill="x", pady=(16, 0))
Btn(btns, "Analyze   Ctrl+Enter", analyze, primary=True).pack(side="left")
Btn(btns, "Open .eml…", open_file).pack(side="left", padx=8)
Btn(btns, "Clear", clear_all).pack(side="left")

# ---- right column
right = tk.Frame(body, bg=P["bg"])
right.grid(row=0, column=1, sticky="nsew", padx=(12, 0))
section_label(right, "Result")

banner = tk.Frame(right, highlightthickness=1)
banner.pack(fill="x")
strip = tk.Frame(banner, width=8)
strip.pack(side="left", fill="y")
banner_in = tk.Frame(banner)
banner_in.pack(side="left", fill="x", expand=True, padx=18, pady=16)
icon_lbl = tk.Label(banner_in, font=("DejaVu Sans", 30))
icon_lbl.pack(side="left", padx=(0, 16))
text_col = tk.Frame(banner_in)
text_col.pack(side="left", fill="x", expand=True)
title_lbl = tk.Label(text_col, font=F(22, "bold"), anchor="w")
title_lbl.pack(fill="x")
note_lbl = tk.Label(text_col, font=F(9, "bold"), anchor="w")
note_lbl.pack(fill="x")
sub_lbl = tk.Label(text_col, font=F(10), anchor="w")
sub_lbl.pack(fill="x", pady=(2, 0))

summary = tk.Frame(right, bg=P["panel"], padx=16, pady=12)
summary.pack(fill="x", pady=(10, 0))
summary.columnconfigure(1, weight=1)
summary_vals = {}
for r, key in enumerate(("From", "Reply-To", "Subject", "Sender domain", "Sender role", "Trust lists")):
    tk.Label(summary, text=key, font=F(9), fg=P["muted"], bg=P["panel"], width=13,
             anchor="w").grid(row=r, column=0, sticky="nw", pady=2)
    lbl = tk.Label(summary, font=F(10), fg=P["text"], bg=P["panel"], anchor="w",
                   justify="left", wraplength=380)
    lbl.grid(row=r, column=1, sticky="w", pady=2)
    summary_vals[key] = lbl

# custom tab bar
tabbar = tk.Frame(right, bg=P["bg"])
tabbar.pack(fill="x", pady=(14, 0))
content = tk.Frame(right, bg=P["panel"])
content.pack(fill="both", expand=True)
rules_sf = ScrollFrame(content, P["panel"])
links_sf = ScrollFrame(content, P["panel"])
facts_sf = ScrollFrame(content, P["panel"])
tab_frames = {"rules": rules_sf, "links": links_sf, "facts": facts_sf}
tab_labels, tab_lines = {}, {}


def show_tab(name):
    for key, frame in tab_frames.items():
        if key == name:
            frame.pack(fill="both", expand=True)
        else:
            frame.pack_forget()
        active = key == name
        tab_labels[key].config(fg=P["text"] if active else P["muted"])
        tab_lines[key].config(bg=P["primary"] if active else P["bg"])


for key in tab_frames:
    cell = tk.Frame(tabbar, bg=P["bg"])
    cell.pack(side="left", padx=(0, 6))
    lbl = tk.Label(cell, text=key.capitalize(), font=F(10, "bold"), bg=P["bg"], padx=12,
                   pady=7, cursor="hand2")
    lbl.pack()
    line = tk.Frame(cell, height=3, bg=P["bg"])
    line.pack(fill="x")
    lbl.bind("<Button-1>", lambda e, k=key: show_tab(k))
    tab_labels[key], tab_lines[key] = lbl, line

footer = tk.Label(root, text="ⓘ  A rule hit is not a phishing verdict — and no hit is not proof of safety.",
                  font=F(9), fg=P["muted"], bg=P["bg"])
footer.grid(row=2, column=0, sticky="w", padx=26, pady=(10, 16))

# initial state
set_status("idle", "Ready", "Paste a raw .eml message and press Analyze.")
reset_results()
show_tab("rules")
root.bind("<Control-Return>", analyze)
root.mainloop()