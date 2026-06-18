import unittest

import shieldcheck


class ShieldCheckTests(unittest.TestCase):
    def test_normalize_url_adds_https_by_default(self):
        self.assertEqual(shieldcheck.normalize_url("example.com"), "https://example.com")

    def test_normalize_url_rejects_non_http_schemes(self):
        with self.assertRaises(ValueError):
            shieldcheck.normalize_url("ftp://example.com")

    def test_grade_boundaries(self):
        self.assertEqual(shieldcheck.grade(95), "A")
        self.assertEqual(shieldcheck.grade(75), "B")
        self.assertEqual(shieldcheck.grade(60), "C")
        self.assertEqual(shieldcheck.grade(40), "D")
        self.assertEqual(shieldcheck.grade(10), "F")

    def test_evaluate_headers_scores_present_headers(self):
        findings = shieldcheck.evaluate_headers(
            {
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY",
            }
        )
        score = sum(finding.points for finding in findings)
        self.assertEqual(score, 40)
        self.assertIn("Content-Security-Policy", [finding.header for finding in findings])


if __name__ == "__main__":
    unittest.main()
