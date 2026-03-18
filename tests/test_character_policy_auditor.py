import json
import unittest

import character_policy_auditor as cpa


class CharacterPolicyAuditorTests(unittest.TestCase):
    def test_allow_regex_blocks_non_letters(self):
        rules = cpa.ValidationRules(allowed_regex=__import__("re").compile(r"[A-Za-z]"))
        results = cpa.audit_characters("a1$", rules)

        self.assertTrue(results[0].allowed)
        self.assertFalse(results[1].allowed)
        self.assertFalse(results[2].allowed)
        self.assertIn("does not match allowed regex", results[1].reasons)

    def test_text_report_contains_suggested_blacklist(self):
        rules = cpa.ValidationRules(allowed_characters=set("abc"))
        results = cpa.audit_characters("ab$", rules)
        report = cpa.format_text_report(results)

        self.assertIn("Blocked: 1", report)
        self.assertIn("Suggested blacklist string:\n  $", report)

    def test_json_payload_shape(self):
        parser = cpa.build_parser()
        args = parser.parse_args(["--charset", "ab$", "--allowlist", "ab", "--format", "json"])
        characters = cpa.build_charset(args)
        rules = cpa.parse_rules(args)
        results = cpa.audit_characters(characters, rules)
        payload = {
            "tested": len(results),
            "allowed": sum(1 for result in results if result.allowed),
            "blocked": sum(1 for result in results if not result.allowed),
            "results": [result.as_dict() for result in results],
            "suggested_blacklist": "".join(result.character for result in results if not result.allowed),
        }

        encoded = json.dumps(payload)
        self.assertIn('"blocked": 1', encoded)
        self.assertIn('"suggested_blacklist": "$"', encoded)


if __name__ == "__main__":
    unittest.main()
