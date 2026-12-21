import io
import json
from contextlib import redirect_stdout
import sys
from pathlib import Path

import backend
from rules import infer


def analyze(email):
    if not isinstance(email, dict):
        raise TypeError("Expected a JSON object")
    fields = ("subject", "from", "reply_to", "date", "body", "html")
    message = {key: email.get(key, "") for key in fields}
    for key, value in message.items():
        if not isinstance(value, str):
            raise TypeError(f"{key} must be a string")

    facts = backend.extract_facts(message)
    status, fired = infer(facts)
    evidence = []
    observations = []
    for context in facts["contexts"]:
        if context["host"]:
            if "navigation_prompt" in context["facts"] or "resource_notice" in context["facts"]:
                observations.append(f'{context["text"][-140:]} → {context["host"]}')
        elif context["text"] not in evidence:
            evidence.append(context["text"])

    return {"facts": facts, "evidence": evidence, "rules": fired,
            "observations": observations, "status": status}


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("example.json")
    try:
        if path.suffix.lower() == ".json":
            email = json.loads(path.read_text(encoding="utf-8-sig"))
        else:
            raw = path.read_bytes().decode("utf-8", errors="surrogateescape")
            # Alex's parser temporarily prints the whole email. Skip its debug output.
            with redirect_stdout(io.StringIO()):
                email = backend.parse_email(raw)
        result = analyze(email)
    except (OSError, ValueError, TypeError) as error:
        sys.exit(f"Input error: {error}")

    print("Subject:", email.get("subject", ""))
    print("From:", email.get("from", ""))
    print("Sender domain:", result["facts"]["sender_domain"] or "unknown")
    print("Links:", len(result["facts"]["links"]))
    print("Assessment:", result["status"])
    for section in ("evidence", "observations", "rules"):
        for item in result[section]:
            print("-", item)
    if not (result["evidence"] or result["observations"] or result["rules"]):
        print("No matching rules or request evidence.")
