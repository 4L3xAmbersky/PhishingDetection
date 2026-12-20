RULES = [
    ("credential_link", {"credential_request", "link"}, "INFO",
     "The message explicitly asks for credentials and includes a link."),
    ("payment_link", {"payment_request", "link"}, "INFO",
     "The message requests payment and includes a link."),
    ("login_link", {"login_prompt", "link"}, "INFO",
     "The email directs the reader to log in, without necessarily naming a password."),
    ("account_link", {"account_action", "link"}, "INFO",
     "An account verification/change is described alongside a link."),
    ("resource_link", {"resource_notice", "link"}, "INFO",
     "A resource is described as available; the link could be an implied access step."),
    ("official_portal_link", {"portal_claim", "link"}, "INFO",
     "The message describes a linked portal/site as official."),
    ("account_consequence_link", {"account_action", "account_consequence", "link"}, "INFO",
     "An account change and potential loss of access appear with a link."),
    ("external_resource_link", {"resource_notice", "outside_org_link"}, "INFO",
     "A resource notice links outside configured institutional/approved hosts (often legitimate)."),
    ("login_path_off_list", {"login_path_hint", "outside_login_hosts"}, "INFO",
     "A URL looks login-related but is not on the configured approved-login list; the path alone proves nothing."),
    ("reply_to_difference", {"reply_to_domain_difference"}, "INFO",
     "Reply-To and From domains differ (common for legitimate mailing services)."),
    ("pressured_credential_link", {"credential_link", "credential_urgency"}, "INFO",
     "A direct credential request and time pressure occur together."),
    ("unapproved_login_link", {"login_prompt", "outside_login_hosts"}, "CHECK",
     "The email asks the reader to log in through a lone link not on the verified login-host list."),
    ("official_external_portal", {"portal_claim", "outside_org_link", "single_link", "trust_configured"}, "CHECK",
     "A site claimed to be official is outside the configured institution and approved login hosts."),
    ("sender_authority_conflict", {"sender_role_conflict"}, "CHECK",
     "A sender independently known as a student makes an account-administration claim."),
    ("displayed_url_mismatch", {"link_label_mismatch"}, "CHECK",
     "Visible URL hostname and actual linked hostname disagree."),
    ("url_with_userinfo", {"url_userinfo"}, "CHECK",
     "A link contains a user-info (@) component that can disguise its true host."),
    ("insecure_login_link", {"login_prompt", "http_link", "single_link"}, "CHECK",
     "The email directs the user to log in using a plain-HTTP link."),
    ("ip_login_link", {"login_prompt", "ip_address_link", "single_link"}, "CHECK",
     "A login instruction points to a numeric IP-address URL."),
    ("official_unapproved_login", {"official_portal_link", "unapproved_login_link"}, "CHECK",
     "A claimed official login is not on the independently verified login-host list."),
]


def infer(facts):
    known = {key for key, value in facts.items() if isinstance(value, bool) and value}
    fired = []
    review = False
    changed = True
    while changed:
        changed = False
        for name, prerequisites, level, explanation in RULES:
            if name not in known and prerequisites <= known:
                known.add(name)
                fired.append(f"[{level}] {name}: {explanation}")
                review |= level == "CHECK"
                changed = True
    if review:
        return "Review suggested (placeholder)", fired
    if fired:
        return "Observations only (placeholder)", fired
    return "No rule triggered (not verified safe)", fired
