import unittest

from tests import _setup  # noqa: F401
from snakeeyes.input_manager import InputError, InputManager
from snakeeyes.models import ScanConfig
from snakeeyes.scope_manager import ScopeManager
from snakeeyes.utils import registered_domain


class InputManagerTests(unittest.TestCase):
    def setUp(self):
        self.im = InputManager()

    def test_adds_scheme_and_lowercases(self):
        n = self.im.receive_input("WWW.Example.COM/Login?a=1#frag")
        self.assertEqual(n.url, "https://www.example.com/Login?a=1")
        self.assertEqual(n.registered_domain, "example.com")

    def test_defanged_urls_are_restored(self):
        self.assertEqual(self.im.receive_input("hxxps://evil[.]example[.]com/x").host, "evil.example.com")

    def test_default_port_is_dropped_custom_kept(self):
        self.assertEqual(self.im.receive_input("http://example.com:80/").url, "http://example.com/")
        self.assertEqual(self.im.receive_input("http://example.com:8080/").url, "http://example.com:8080/")

    def test_rejects_bad_input(self):
        for bad in ["", "   ", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.com", "http://", "nodots"]:
            with self.subTest(bad=bad):
                with self.assertRaises(InputError):
                    self.im.receive_input(bad)

    def test_idn_is_punycoded(self):
        self.assertTrue(self.im.receive_input("https://bücher.example/").host.startswith("xn--"))

    def test_registered_domain_handles_indonesian_suffixes(self):
        self.assertEqual(registered_domain("login.bank.co.id"), "bank.co.id")
        self.assertEqual(registered_domain("a.b.example.com"), "example.com")


class ScopeTests(unittest.TestCase):
    def make(self, url="https://shop.example.com/", **kw):
        cfg = ScanConfig(url=url, **kw)
        return ScopeManager(InputManager().receive_input(url), cfg)

    def test_same_registered_domain_in_scope(self):
        s = self.make()
        self.assertTrue(s.is_in_scope_host("cdn.example.com"))
        self.assertFalse(s.is_in_scope_host("evil.org"))

    def test_subdomains_can_be_excluded(self):
        s = self.make(include_subdomains=False)
        self.assertTrue(s.is_in_scope_host("shop.example.com"))
        self.assertFalse(s.is_in_scope_host("cdn.example.com"))

    def test_limits_and_static_files(self):
        s = self.make(max_depth=1, max_pages=2)
        self.assertTrue(s.is_allowed("https://shop.example.com/a", 1).allowed)
        self.assertFalse(s.is_allowed("https://shop.example.com/a", 2).allowed)
        self.assertFalse(s.is_allowed("https://shop.example.com/logo.png", 1).allowed)
        s.pages_fetched = 2
        self.assertEqual(s.is_allowed("https://shop.example.com/b", 1).reason, "max pages reached")

    def test_robots_rules_are_parsed_and_enforced(self):
        s = self.make()
        s.load_robots("User-agent: *\nDisallow: /admin/\nSitemap: https://shop.example.com/sm.xml\n")
        self.assertEqual(s.robots_disallowed, ["/admin/"])
        self.assertEqual(s.robots_sitemaps, ["https://shop.example.com/sm.xml"])
        self.assertFalse(s.is_allowed("https://shop.example.com/admin/x", 1).allowed)
        self.assertTrue(s.is_allowed("https://shop.example.com/public", 1).allowed)

    def test_private_targets_blocked_unless_allowed(self):
        blocked = self.make("http://127.0.0.1:9/")
        self.assertFalse(blocked.check_target_safety("127.0.0.1")[0])
        allowed = self.make("http://127.0.0.1:9/", allow_private=True)
        self.assertTrue(allowed.check_target_safety("127.0.0.1")[0])


if __name__ == "__main__":
    unittest.main()
