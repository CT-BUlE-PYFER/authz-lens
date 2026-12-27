import os
import unittest

from authz_lens.analyzer import scan_plugin

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "fixtures", "demo-plugin")


class RuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.findings, cls.stats = scan_plugin(FIXTURE, "demo-plugin")

    def by_rule(self, rule):
        return [f for f in self.findings if f.rule == rule]

    def test_all_rules_fire(self):
        rules = {f.rule for f in self.findings}
        self.assertEqual(
            rules,
            {"AUTHZ_NO_GATE", "AUTHZ_NONCE_ONLY",
             "AUTHZ_ROLE_CONFUSION", "REDIRECT_NO_EXIT"},
        )

    def test_no_gate_handlers(self):
        hooks = {f.hook for f in self.by_rule("AUTHZ_NO_GATE")}
        self.assertEqual(
            hooks, {"wp_ajax_demo_delete_logs", "wp_ajax_nopriv_demo_ping"}
        )

    def test_nonce_only(self):
        hits = self.by_rule("AUTHZ_NONCE_ONLY")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].hook, "wp_ajax_demo_save_setting")
        self.assertIn("update_option", hits[0].sinks)

    def test_role_confusion(self):
        hits = self.by_rule("AUTHZ_ROLE_CONFUSION")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].hook, "wp_ajax_demo_reset_token")

    def test_guarded_handlers_not_flagged(self):
        flagged = {f.hook for f in self.findings}
        self.assertNotIn("wp_ajax_demo_guarded", flagged)
        self.assertNotIn("admin_post_demo_helper", flagged)

    def test_redirect_without_exit(self):
        hits = self.by_rule("REDIRECT_NO_EXIT")
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0].snippet.startswith("header"))


if __name__ == "__main__":
    unittest.main()