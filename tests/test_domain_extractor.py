"""Unit tests for the domain extraction engine.

No network access: DNS, ASN and VirusTotal calls are mocked.
Run with:  python -m unittest discover -s tests -v
(also collected by pytest)
"""

import os
import tempfile
import unittest
from unittest import mock

import domain_extractor
from domain_extractor import (
    extract_domains,
    get_vt_api_key,
    is_valid_domain_format,
    normalize_domain,
)


class TestExtractDomains(unittest.TestCase):
    def test_simple_domain_in_free_text(self):
        self.assertEqual(
            extract_domains("please visit example.com today"), ["example.com"]
        )

    def test_subdomains_are_preserved(self):
        self.assertEqual(
            extract_domains("a.b.c.example.co.il and www.example.com"),
            ["a.b.c.example.co.il", "www.example.com"],
        )

    def test_extraction_from_url(self):
        text = "see https://sub.example.com:8080/path/page?q=1#frag end"
        self.assertEqual(extract_domains(text), ["sub.example.com"])

    def test_extraction_from_html_and_email(self):
        text = (
            '<a href="https://www.example.com/x">link</a> '
            "contact admin@mail.example.net please"
        )
        self.assertEqual(
            extract_domains(text), ["www.example.com", "mail.example.net"]
        )

    def test_surrounding_punctuation(self):
        text = '(example.com), "test.org." [demo.net]; <sample.io>!'
        self.assertEqual(
            extract_domains(text),
            ["example.com", "test.org", "demo.net", "sample.io"],
        )

    def test_trailing_dot_and_sentence_boundary(self):
        self.assertEqual(
            extract_domains("It is example.com. Next is other.org."),
            ["example.com", "other.org"],
        )

    def test_duplicates_and_case_normalization(self):
        self.assertEqual(
            extract_domains("EXAMPLE.com example.COM Example.Com other.org"),
            ["example.com", "other.org"],
        )

    def test_order_of_first_appearance_is_kept(self):
        self.assertEqual(
            extract_domains("b.org a.com b.org c.net a.com"),
            ["b.org", "a.com", "c.net"],
        )

    def test_unicode_idn_normalized_to_punycode(self):
        self.assertEqual(extract_domains("münchen.de"), ["xn--mnchen-3ya.de"])

    def test_idn_unicode_punycode_and_case_dedupe_together(self):
        text = "münchen.de xn--mnchen-3ya.de MÜNCHEN.DE"
        self.assertEqual(extract_domains(text), ["xn--mnchen-3ya.de"])

    def test_hebrew_idn(self):
        result = extract_domains("דוגמה.ישראל")
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0].startswith("xn--"))
        self.assertTrue(is_valid_domain_format(result[0]))

    def test_no_domains_in_plain_text(self):
        self.assertEqual(extract_domains("hello world, no domains here"), [])
        self.assertEqual(extract_domains(""), [])

    def test_ip_addresses_and_versions_are_not_domains(self):
        self.assertEqual(
            extract_domains("host 192.168.1.1 version 1.2.3"), []
        )

    def test_partial_tld_match_is_rejected(self):
        # Regression: "example.c0m" used to be extracted as "example.c"
        self.assertEqual(extract_domains("example.c0m"), [])

    def test_hyphen_rules(self):
        self.assertEqual(
            extract_domains("a--b.com bad-.com"), ["a--b.com"]
        )


class TestIsValidDomainFormat(unittest.TestCase):
    def test_valid_domains(self):
        for domain in ["example.com", "sub.example.co.il", "a-b.example.org",
                       "xn--mnchen-3ya.de", "münchen.de"]:
            with self.subTest(domain=domain):
                self.assertTrue(is_valid_domain_format(domain))

    def test_invalid_domains(self):
        for domain in ["example", ".example.com", "example..com",
                       "-example.com", "example-.com", "example.c",
                       "example.123", "", "exa mple.com"]:
            with self.subTest(domain=domain):
                self.assertFalse(is_valid_domain_format(domain))

    def test_label_and_total_length_limits(self):
        self.assertFalse(is_valid_domain_format("a" * 64 + ".com"))
        self.assertTrue(is_valid_domain_format("a" * 63 + ".com"))


class TestNormalizeDomain(unittest.TestCase):
    def test_lowercase_and_trailing_dot(self):
        self.assertEqual(normalize_domain("Example.COM."), "example.com")

    def test_idn_to_punycode(self):
        self.assertEqual(normalize_domain("München.DE"), "xn--mnchen-3ya.de")

    def test_empty_input(self):
        self.assertIsNone(normalize_domain(""))
        self.assertIsNone(normalize_domain("."))


class TestVtApiKeyResolution(unittest.TestCase):
    def test_no_key_anywhere_returns_none(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(get_vt_api_key())
            self.assertIsNone(get_vt_api_key(""))

    def test_key_from_environment(self):
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": " dummy "}):
            self.assertEqual(get_vt_api_key(), "dummy")

    def test_explicit_argument_wins_over_environment(self):
        with mock.patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "env-key"}):
            self.assertEqual(get_vt_api_key("arg-key"), "arg-key")


class TestProcessFileWithoutVtKey(unittest.TestCase):
    def test_virustotal_skipped_when_no_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "in.txt")
            dst = os.path.join(tmp, "out.txt")
            with open(src, "w", encoding="utf-8") as f:
                f.write("visit example.com and test.org")
            with mock.patch.object(
                domain_extractor, "get_domain_ip", return_value=None
            ), mock.patch.object(
                domain_extractor, "check_domain_virustotal"
            ) as vt_mock, mock.patch.object(
                domain_extractor, "get_asn_info", return_value=None
            ):
                domain_extractor.process_file(src, dst, vt_api_key=None)
            vt_mock.assert_not_called()
            with open(dst, encoding="utf-8") as f:
                self.assertEqual(f.read().splitlines(),
                                 ["example.com", "test.org"])


class TestCheckDomainVirusTotal(unittest.TestCase):
    def _mock_response(self, stats, status_code=200):
        resp = mock.Mock(status_code=status_code)
        resp.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": stats}}
        }
        return resp

    def test_clean_malicious_suspicious(self):
        cases = [
            ({"malicious": 0, "suspicious": 0}, "clean"),
            ({"malicious": 2, "suspicious": 0}, "malicious"),
            ({"malicious": 0, "suspicious": 1}, "suspicious"),
        ]
        for stats, expected in cases:
            with self.subTest(expected=expected), mock.patch.object(
                domain_extractor.requests, "get",
                return_value=self._mock_response(stats),
            ):
                self.assertEqual(
                    domain_extractor.check_domain_virustotal(
                        "example.com", "dummy"
                    ),
                    expected,
                )

    def test_http_error_returns_none(self):
        with mock.patch.object(
            domain_extractor.requests, "get",
            return_value=self._mock_response({}, status_code=401),
        ):
            self.assertIsNone(
                domain_extractor.check_domain_virustotal("example.com", "dummy")
            )


if __name__ == "__main__":
    unittest.main()
