# These two checks concern the whole message.
MESSAGE_RULES = [
    ("reply_to_difference", {"reply_to_domain_difference"}, "INFO",
     "Replies go to a different domain. Mailing services sometimes do this."),
    ("sender_authority_conflict", {"sender_role_conflict"}, "CHECK",
     "A sender known as a student makes an account administration claim."),
]

CONTEXT_RULES = [
    ("direct_secret", {"credential_request"}, "CHECK",
     "The message asks the reader to supply a password or verification code."),
    ("payment_request_seen", {"payment_request"}, "INFO",
     "The reader is asked to make a payment."),
    ("pressured_payment", {"payment_request_seen", "urgency"}, "CHECK",
     "A payment instruction comes with a short deadline."),
    ("pressured_credentials", {"direct_secret", "urgency"}, "CHECK",
     "Time pressure accompanies the request for credentials."),
    ("changed_payment_destination", {"payment_redirect"}, "INFO",
     "The reader is asked to use new payment details."),
    ("rushed_redirection", {"changed_payment_destination", "urgency"}, "CHECK",
     "The change of payment destination comes with time pressure."),
    ("redirected_reply", {"changed_payment_destination", "reply_to_domain_difference"}, "CHECK",
     "A payment change is requested and replies go to another domain."),
    ("embedded_domain", {"embedded_sender_domain"}, "CHECK",
     "The address includes the sender domain followed by another domain."),
    ("displayed_url_mismatch", {"link_label_mismatch"}, "CHECK",
     "The displayed domain differs from the actual destination."),
    ("url_with_userinfo", {"url_userinfo"}, "CHECK",
     "The address includes a user-info component that can obscure the host."),
    ("resource_link", {"resource_notice", "link"}, "INFO",
     "A resource notice is followed by a link."),
    ("implied_access", {"resource", "navigation_prompt", "link"}, "INFO",
     "The reader is directed to a linked resource."),
    ("account_link", {"account_action", "link"}, "INFO",
     "The link accompanies a request to change or confirm account details."),
    ("login_link", {"login_prompt", "link"}, "INFO",
     "The reader is asked to sign in."),
    ("implied_login", {"implied_access", "login_path_hint"}, "INFO",
     "The destination suggests a sign-in step to access the resource."),
    ("notice_login", {"resource_link", "login_path_hint"}, "INFO",
     "The notice links to a possible sign-in page."),
    ("account_login", {"account_link", "login_path_hint"}, "INFO",
     "The account action leads to a possible sign-in page."),
    ("possible_login", {"navigation_prompt", "login_path_hint", "link"}, "INFO",
     "The requested action points to a possible sign-in page."),
    ("pressured_change", {"account_link", "urgency", "different_domain"}, "CHECK",
     "The reader is pressed to change account details on a different domain."),
    ("review_activity", {"activity_alert", "navigation_prompt", "link"}, "INFO",
     "An activity alert asks the reader to follow a link to respond."),
    ("external_activity_review", {"review_activity", "different_domain"}, "CHECK",
     "The alert asks the reader to act on a different domain from the sender."),
    ("account_pressure", {"account_consequence", "navigation_prompt", "link"}, "CHECK",
     "The message directs the reader to act through a link to avoid losing access."),
    ("urgent_external_access", {"implied_access", "urgency", "different_domain"}, "CHECK",
     "The reader is pressed to open a resource on a different domain from the sender."),
    ("external_sign_in", {"sign_in_step", "different_domain"}, "CHECK",
     "The possible login is on a different domain from the sender. Check the destination."),
    ("insecure_login_link", {"sign_in_step", "http_link"}, "CHECK",
     "The possible sign-in uses an unencrypted HTTP link."),
    ("ip_login_link", {"sign_in_step", "ip_address_link"}, "CHECK",
     "The possible sign-in points to a numeric IP address."),
    ("unapproved_login_link", {"sign_in_step", "outside_login_hosts"}, "CHECK",
     "The site is absent from the configured login hosts."),
    ("official_external_portal", {"portal_claim", "outside_org_link"}, "CHECK",
     "The claimed official portal is outside the configured domains."),
]
RULES = MESSAGE_RULES + CONTEXT_RULES


def infer(facts):
    summary = {k for k, v in facts.items() if v is True}
    fired = []
    for name, required, level, explanation in MESSAGE_RULES:
        if required <= summary:
            fired.append(f"[{level}] {name}: {explanation}")

    for context in facts.get("contexts", [{"facts": summary, "host": "", "text": ""}]):
        known = set(context["facts"])
        host = context["host"]
        quote = context["text"][-140:]
        changed = True
        while changed:
            changed = False
            for name, required, level, explanation in CONTEXT_RULES:
                if name in known or not required <= known:
                    continue
                known.add(name)
                changed = True
                if name in ("implied_login", "notice_login", "login_link", "account_login", "possible_login"):
                    if "sign_in_step" in known:
                        continue
                    known.add("sign_in_step")
                if name == "resource_link" and "navigation_prompt" in known:
                    continue
                detail = f" Destination: {host}." if host else ""
                if quote and (level == "CHECK" or not host):
                    detail += f' “{quote}”'
                message = f"[{level}] {name}: {explanation}{detail}"
                if message not in fired:
                    fired.append(message)

    if any(line.startswith("[CHECK]") for line in fired):
        return "Review suggested", fired
    if fired:
        return "Observations only", fired
    return "No rule triggered (not verified safe)", fired
