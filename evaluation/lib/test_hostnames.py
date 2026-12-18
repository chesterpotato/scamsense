"""Tests for lib.hostnames: list values -> canonical hostnames (string processing only)."""

import unittest

from .hostnames import MAX_URL_LENGTH, ParsedValue, RejectedValue, clean_value, parse_list_value


class CleanValueTest(unittest.TestCase):
    def test_removes_invisible_characters_and_normalises(self):
        self.assertEqual(clean_value("\ufeff exa\u200bmple.com "), "example.com")
        self.assertEqual(clean_value("ｅｘａｍｐｌｅ。com"), "example.com")
        self.assertEqual(clean_value("example\uff0ecom"), "example.com")

    def test_cuts_at_whitespace_and_strips_semicolons(self):
        self.assertEqual(clean_value(";;http://example.org trailing words"), "http://example.org")
        self.assertEqual(clean_value("   "), "")


class ParseListValueTest(unittest.TestCase):
    def assertHost(self, value, host, kind="domain", url=None):
        parsed = parse_list_value(value)
        self.assertEqual((parsed.host, parsed.kind), (host, kind), value)
        if url is not None:
            self.assertEqual(parsed.url, url, value)

    def assertRejected(self, value, reason):
        with self.assertRaises(RejectedValue) as caught:
            parse_list_value(value)
        self.assertEqual(caught.exception.reason, reason, value)

    def test_bare_hosts_have_no_url(self):
        self.assertHost("Example.COM", "example.com", url="")
        self.assertHost("example.com/", "example.com", url="")
        self.assertHost("example.com.", "example.com", url="")
        self.assertHost("*.example.com", "example.com", url="")

    def test_urls_keep_the_location(self):
        self.assertHost("HTTPS://Example.com/login?x=1", "example.com", url="https://Example.com/login?x=1")
        self.assertHost("evil.example/path", "evil.example", url="http://evil.example/path")
        self.assertHost("//evil.example/x", "evil.example", url="http://evil.example/x")
        self.assertHost("evil.example:8080", "evil.example", url="http://evil.example:8080")

    def test_userinfo_is_not_the_host(self):
        self.assertHost("https://bank.com@evil.example/", "evil.example")

    def test_backslashes_are_path_separators(self):
        self.assertHost("https://evil.example\\login", "evil.example", url="https://evil.example/login")

    def test_ip_literals(self):
        self.assertHost("http://192.0.2.1/x", "192.0.2.1", kind="ipv4")
        self.assertHost("http://[2001:db8:0::1]/", "2001:db8::1", kind="ipv6")

    def test_idn_labels_become_a_labels(self):
        self.assertHost("http://例子.台灣/", "xn--fsqu00a.xn--kpry57d")

    def test_underscores_are_accepted(self):
        self.assertHost("a_b.example.com", "a_b.example.com")

    def test_overlong_urls_are_not_kept(self):
        parsed = parse_list_value("https://example.com/" + "a" * MAX_URL_LENGTH)
        self.assertEqual(parsed, ParsedValue("example.com", "domain", ""))

    def test_rejections(self):
        cases = {
            "": "empty",
            "?foo=bar": "question_mark_prefix",
            "ftp://example.com/": "unsupported_scheme",
            "javascript:alert(1)": "unparsable_url",
            "http://example.com:99999/": "unparsable_url",
            "http://": "no_host",
            "http://a..b.com": "empty_label",
            "exa$mple.com": "bad_label",
            "-bad.com": "bad_label",
            "a" * 64 + ".com": "bad_label",
            "localhost": "single_label",
            "example.123": "bad_tld",
            ".".join(["a" * 60] * 5) + ".com": "too_long",
            "".join(chr(0x4E00 + 97 * i) for i in range(40)) + ".com": "idna_error",
        }
        for value, reason in cases.items():
            self.assertRejected(value, reason)


if __name__ == "__main__":
    unittest.main()
