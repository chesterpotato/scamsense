"""Tests for lib.psl against the bundled extension/data/public_suffix_list.dat."""

import unittest

from .psl import PublicSuffixes


class PublicSuffixesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psl = PublicSuffixes()

    def test_icann_suffixes(self):
        self.assertEqual(self.psl.public_suffix("www.cathaybk.com.tw"), "com.tw")
        self.assertEqual(self.psl.registrable_domain("www.cathaybk.com.tw"), "cathaybk.com.tw")
        self.assertEqual(self.psl.split("login.www.bbc.co.uk"), ("bbc", "co.uk"))

    def test_private_section_is_honoured(self):
        self.assertEqual(self.psl.split("foo.github.io"), ("foo", "github.io"))
        self.assertEqual(self.psl.split("shop.stock0372.netlify.app"), ("stock0372", "netlify.app"))
        self.assertEqual(self.psl.split("x.shilic.s3.ap-east-1.amazonaws.com"), ("shilic", "s3.ap-east-1.amazonaws.com"))

    def test_public_suffix_itself_has_no_registrable_domain(self):
        self.assertIsNone(self.psl.registrable_domain("github.io"))
        self.assertIsNone(self.psl.split("com.tw"))

    def test_unknown_tld_is_its_own_suffix(self):
        self.assertEqual(self.psl.split("www.example.zzzz"), ("example", "zzzz"))

    def test_idn_suffix(self):
        self.assertEqual(self.psl.split("www.xn--fsqu00a.xn--kpry57d"), ("xn--fsqu00a", "xn--kpry57d"))


if __name__ == "__main__":
    unittest.main()
