import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("check_public_tree", ROOT / "ci" / "check_public_tree.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class PublicTreeTest(unittest.TestCase):
    def test_repository_is_clean(self):
        self.assertEqual(check.scan(ROOT), [])

    def scan_text(self, name, text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            return check.scan(Path(d))

    def test_refuses_private_material(self):
        key = "PrivateKey = " + "A" * 43 + "="
        cases = {
            "docs/a.md": key,
            "docs/b.md": "vless://" + "1" * 36 + "@vpn.real-host.net:443?security=reality",
            "docs/d.md": "connect to " + ".".join(("8", "34", "12", "9")),
            "docs/e.md": "https://admin:hunter2pass@" + "panel.real-host.net/",
            "docs/f.md": "token ghp_" + "a" * 36,
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                self.assertTrue(self.scan_text(name, text), name)

    def test_allows_examples(self):
        for text in ("vless://uuid@vpn.example.com:443", "198.51.100.7", "https://user:password@example.com/", "1.1.1.1"):
            with self.subTest(text=text):
                self.assertEqual(self.scan_text("docs/x.md", text), [])

    def test_private_needles_file(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".private-needles").write_text("# live names\nvpn.owner-private.example\n")
            (root / "docs").mkdir()
            (root / "docs" / "a.md").write_text("host vpn.owner-private.example")
            self.assertTrue(check.scan(root))
            (root / "docs" / "a.md").write_text("host vpn.example.com")
            self.assertEqual(check.scan(root), [])

    def test_private_files_refused(self):
        self.assertTrue(self.scan_text("files/etc/flr-runtime/custom-rules.json", "{}"))
        self.assertTrue(self.scan_text("keys/router.key", "x"))

    def test_only_approved_public_ranges_in_stock_telegram_file(self):
        path = "policy/stock/tunnel/rulesets/vpn-services.json"
        official = '{"version":3,"rules":[{"ip_cidr":["149.154.160.0/20"]}]}'
        self.assertEqual(self.scan_text(path, official), [])
        self.assertTrue(self.scan_text(path, official.replace("/20", "/16")))
        self.assertTrue(self.scan_text(path, official.replace("149.154.160.0", "8.34.12.0")))
        self.assertTrue(self.scan_text("policy/stock/full-proxy/rulesets/vpn-services.json", official))

    def test_stock_policy_still_scans_for_private_needles(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / ".private-needles").write_text("149.154.160.0\n")
            path = root / "policy/stock/tunnel/rulesets/vpn-services.json"
            path.parent.mkdir(parents=True)
            path.write_text('{"version":3,"rules":[{"ip_cidr":["149.154.160.0/20"]}]}')
            self.assertIn(f"{path.relative_to(root)}: live deployment identifier", check.scan(root))


if __name__ == "__main__":
    unittest.main()
