import unittest

from remediate import CURVES, PROTOCOLS, remediate


class RemediateTests(unittest.TestCase):
    def test_upgrades_old_protocols_and_curve(self):
        out = remediate("  ssl_protocols TLSv1 TLSv1.1;\n  ssl_ecdh_curve prime256v1;\n")
        self.assertEqual(out, f"  {PROTOCOLS}\n  {CURVES}\n")

    def test_adds_curve_when_missing(self):
        out = remediate("    ssl_protocols TLSv1.2;\n")
        self.assertEqual(out, f"    {PROTOCOLS}\n    {CURVES}\n")

    def test_running_twice_changes_nothing(self):
        once = remediate("ssl_protocols TLSv1;\n")
        self.assertEqual(remediate(once), once)

    def test_ignores_comments_and_non_tls_files(self):
        text = "# ssl_protocols TLSv1;\nserver { listen 80; }\n"
        self.assertEqual(remediate(text), text)


if __name__ == "__main__":
    unittest.main()
