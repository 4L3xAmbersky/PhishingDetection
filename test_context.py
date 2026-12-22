import json
import re
import unittest
from pathlib import Path

from analyze import analyze
from backend import extract_facts
from rules import infer, RULES


class ContextTests(unittest.TestCase):
    def test_examples(self):
        for file, status in [
            ("example.json", "No rule triggered (not verified safe)"),
            ("request.json", "Review suggested"),
            ("results.json", "Review suggested"),
        ]:
            with self.subTest(file=file):
                data = json.loads(Path(__file__).with_name(file).read_text(encoding="utf-8"))
                result = analyze(data)
                self.assertEqual(result["status"], status)
                self.assertEqual(json.loads(json.dumps(result)), result)

    def test_same_message_different_destination(self):
        message = {"from": "Team <team@campus.example>", "subject": "Exam results"}
        for address, expected in [
            ("https://campus.example/results", {"implied_access"}),
            ("https://portal.campus.example/login", {"implied_access", "implied_login"}),
            ("https://elsewhere.example/login", {"implied_access", "implied_login", "external_sign_in"}),
            ("https://elsewhere.example/report", {"implied_access"}),
        ]:
            with self.subTest(address=address):
                message["html"] = f'<p>Your results are ready.</p><a href="{address}">View results</a>'
                result = analyze(message)
                names = {line.split()[1].rstrip(":") for line in result["rules"]}
                self.assertEqual(names, expected)

    def test_local_evidence(self):
        for body, expected in [
            ("Never share your password.", set()),
            ("Do not sign in at https://remote.example/login", set()),
            ("Scammers may ask you to enter your password.", set()),
            ("FYI\n> Please send me your password.", set()),
            ("Please send me your\nverification code.", {"direct_secret"}),
            ("Please use the new bank details for this invoice.", {"changed_payment_destination"}),
            ("Please use the new bank details by noon.", {"changed_payment_destination", "rushed_redirection"}),
            ("Never use new bank details by noon.", set()),
            ("Your mailbox will be suspended. Restore access https://remote.example/go", {"account_pressure"}),
            ("To avoid suspension of your account, verify here https://remote.example/go", {"account_pressure"}),
            ("Unusual activity detected. Review now https://remote.example/t/137", {"external_activity_review"}),
            ("Unusual activity detected. No action required.", set()),
            ("Do not click here to review unusual activity https://remote.example/t/137", set()),
            ("Continue https://remote.example/sso", {"possible_login", "external_sign_in"}),
            ("Continue https://remote.example/help", set()),
            ("Your document is ready. Open here https://remote.example/si%67nin", {"implied_login"}),
            ("Open your payslip immediately https://remote.example/view", {"urgent_external_access"}),
            ("Your invoice is ready. [Review invoice](https://192.0.2.1/login)", {"ip_login_link"}),
            ("View your results https://campus.example.remote.example/x", {"embedded_domain"}),
            ("Your grades are ready. Vi\u200bew them https://remote.example/login", {"implied_login"}),
            ("Log in at http://campus.example/", {"insecure_login_link"}),
            ("Your document is ready. Open it: https://campus.example/doc\n"
             "Unsubscribe https://remote.example/login", {"implied_access"}),
        ]:
            with self.subTest(body=body):
                result = analyze({"body": body, "from": "Support team@campus.example"})
                names = {line.split()[1].rstrip(":") for line in result["rules"]}
                if expected:
                    self.assertTrue(expected <= names, names)
                else:
                    self.assertEqual(names, set())
                if "Unsubscribe" in body:
                    self.assertEqual(names, expected)

    def test_plain_notice_and_html_button(self):
        message = {"body": "Emma shared a folder with you.",
                   "html": '<a href="https://files.example/sso">Open</a>'}
        analysis = analyze(message)
        self.assertIn("implied_login", str(analysis["rules"]))
        self.assertEqual(analysis["status"], "Observations only")
        self.assertFalse(analysis["facts"]["different_domain"])

    def test_separate_renditions(self):
        message = {"body": "Your results are ready. Download now.",
                   "html": '<a href="https://campus.example/results">View results</a>'
                           '<a href="https://other.example/login">Support</a>'}
        analysis = analyze(message)
        self.assertEqual(analysis["status"], "Observations only")
        self.assertNotIn("implied_login", str(analysis["rules"]))
        self.assertTrue(analysis["facts"]["login_path_hint"])

    def test_isolated_buttons(self):
        for html in [
            '<a href="https://campus.example/file">View results</a>'
            '<a href="http://192.0.2.1/login">Privacy policy</a>',
            '<a href="https://campus.example/file">View results</a>'
            '<a href="https://outside.example/login">Support</a>',
        ]:
            result = analyze({"from": "test@campus.example", "html": html})
            self.assertEqual(len(result["facts"]["links"]), 2)
            self.assertTrue(result["facts"]["login_path_hint"])
            self.assertEqual(result["status"], "Observations only")
            self.assertNotIn("implied_login", str(result["rules"]))

    def test_html_labels_and_optional_settings(self):
        message = {"from": "office@campus.example", "subject": "New document",
                   "html": '<a href="https://sso.example/login"><img alt="Review document"></a>'}
        facts = extract_facts(message, login_hosts=["sso.example"])
        status, rules = infer(facts)
        self.assertEqual(status, "Observations only")
        self.assertIn("implied_login", str(rules))
        message["html"] = '<a href="https://elsewhere.example"><b>campus.example</b></a>'
        self.assertIn("displayed_url_mismatch", str(analyze(message)["rules"]))

    def test_contract(self):
        with self.assertRaises(TypeError):
            analyze({"body": ["line 1", "line 2"]})
        with self.assertRaises(ValueError):
            analyze({"html": "<style>login</style>"})
        message = {"from": "Emma emma@campus.example", "reply_to": "x@billing.example",
                   "subject": "Payroll", "date": "Fri, 18 Dec 2026 14:30:00 +0100",
                   "body": "Please use the new bank details by 2026-12-19.", "html": ""}
        original = dict(message)
        result = analyze(message)
        self.assertEqual(message, original)
        self.assertEqual(result["facts"]["sender_domain"], "campus.example")
        self.assertIn("rushed_redirection", str(result["rules"]))
        self.assertIn("redirected_reply", str(result["rules"]))
        self.assertEqual(infer(extract_facts(message)), (result["status"], result["rules"]))
        names = {name for name, _, _, _ in RULES}
        for item in result["rules"]:
            match = re.match(r"\[(CHECK|INFO)\] (\w+): .+", item)
            self.assertIsNotNone(match)
            self.assertIn(match[2], names)


if __name__ == "__main__":
    unittest.main()
