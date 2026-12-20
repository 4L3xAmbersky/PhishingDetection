import tkinter as tk
from tkinter.scrolledtext import ScrolledText

from backend import parse_email, extract_facts
from rules import infer

INSTITUTION_DOMAINS = ()       # e.g. ("university.example",)
APPROVED_LOGIN_HOSTS = ()      # e.g. ("login.university.example",)
SENDER_ROLES = {}              # e.g. {"known-student@university.example": "student"}


def analyze():
    raw = source.get("1.0", "end-1c")
    if not raw.strip():
        show("Paste a raw .eml email first.")
        return
    org_domains = tuple(d.strip() for d in org_entry.get().split(",") if d.strip())
    login_hosts = tuple(d.strip() for d in login_entry.get().split(",") if d.strip())
    try:
        email = parse_email(raw)
        facts = extract_facts(email, institution_domains=org_domains,
                              login_hosts=login_hosts,
                              sender_roles=SENDER_ROLES)
        status, rules = infer(facts)
    except Exception as exc:
        show(f"Could not analyze email: {exc}")
        return

    observed = [key for key, value in facts.items() if isinstance(value, bool) and value]
    urls = ["  - " + item["url"] + "  [host: " + item["host"] + "]"
            for item in facts["links"]]
    output = [
        f"From: {email['from']}", f"Subject: {email['subject']}",
        f"Sender domain: {facts['sender_domain'] or '(unknown)'}",
        f"Known sender role: {facts['sender_role']}",
        f"Institutional hosts configured: {', '.join(org_domains) or 'no'}",
        f"Approved login hosts configured: {', '.join(login_hosts) or 'no'}", "",
        "Status: " + status,
        "Observed facts: " + (", ".join(observed) or "none"), "",
        "Links:", *(urls or ["  (none)"]), "",
        "Triggered rules:", *( ["  - " + rule for rule in rules] if rules else ["  (none)"] ),
        "", "A rule hit is not a phishing verdict.",
    ]
    show("\n".join(output))


def show(text):
    result.config(state="normal")
    result.delete("1.0", "end")
    result.insert("1.0", text)
    result.config(state="disabled")


root = tk.Tk()
root.title("Email rule checker — evidence only")
root.geometry("860x690")

tk.Label(root, text="Paste raw .eml message:").pack(anchor="w", padx=12, pady=(12, 2))
source = ScrolledText(root, height=14, wrap="word")
source.pack(fill="both", expand=True, padx=12)
tk.Label(root, text="Verified institution domains (optional, comma-separated):").pack(
    anchor="w", padx=12, pady=(6, 0))
org_entry = tk.Entry(root)
org_entry.insert(0, ", ".join(INSTITUTION_DOMAINS))
org_entry.pack(fill="x", padx=12)
tk.Label(root, text="Approved login hosts (optional, comma-separated):").pack(
    anchor="w", padx=12, pady=(6, 0))
login_entry = tk.Entry(root)
login_entry.insert(0, ", ".join(APPROVED_LOGIN_HOSTS))
login_entry.pack(fill="x", padx=12)
tk.Button(root, text="Analyze", command=analyze).pack(pady=8)
tk.Label(root, text="Detected facts and fired rules:").pack(anchor="w", padx=12)
result = ScrolledText(root, height=17, wrap="word", state="disabled")
result.pack(fill="both", expand=True, padx=12, pady=(2, 12))
root.mainloop()
