import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "ci"))

import sing_box_source as source
from engine_releases import IntegrityError
from test_sing_box_source_build import PIN


def official_pin(version="9.2.3"):
    return {**PIN, "version": version + "-flr-random-sni.1", "package_version": version + ".1",
            "upstream_version": version, "upstream_tag": "v" + version,
            "upstream_commit": "a" * 40, "upstream_tree": "b" * 40,
            "source_url": source.source_url("a" * 40),
            "go_version": "1.99.2", "packaging": source.OFFICIAL_PACKAGING}


class API:
    def __init__(self, release, commit, tree):
        self.repo = "SagerNet/sing-box"
        self.release = release
        self.commit = commit
        self.tree = tree
        self.requested = []

    def json(self, path):
        self.requested.append(path)
        if path == self.repo + "/releases/latest":
            return self.release
        if path == self.repo + "/commits/v9.2.3":
            return self.commit
        if path == self.repo + "/git/trees/" + "b" * 40 + "?recursive=1":
            return self.tree
        raise AssertionError(path)


class LatestSource(unittest.TestCase):
    def test_latest_fetch_uses_official_stable_release_and_its_commit(self):
        api = API({"tag_name": "v9.2.3", "prerelease": False, "draft": False},
                  {"sha": "a" * 40, "commit": {"tree": {"sha": "b" * 40}}},
                  {"sha": "b" * 40, "tree": [], "truncated": False})
        identity, tree = source.resolve_latest_source(api)
        self.assertEqual(identity, {
            "upstream_tag": "v9.2.3", "upstream_version": "9.2.3",
            "upstream_commit": "a" * 40, "upstream_tree": "b" * 40,
            "source_url": "https://codeload.github.com/SagerNet/sing-box/tar.gz/" + "a" * 40,
        })
        self.assertIs(tree, api.tree)
        self.assertIn("SagerNet/sing-box/commits/v9.2.3", api.requested)
        api.release["prerelease"] = True
        with self.assertRaises(IntegrityError):
            source.resolve_latest_source(api)

    def test_downloaded_source_must_match_official_git_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "go.mod"
            body = b"module example.org/synthetic\n"
            path.write_bytes(body)
            blob = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body).hexdigest()
            tree = {"sha": "b" * 40, "truncated": False, "tree": [
                {"path": "go.mod", "type": "blob", "mode": "100644", "sha": blob},
                {"path": "submodule", "type": "commit", "mode": "160000", "sha": "c" * 40},
            ]}
            source.verify_official_tree(tmp, tree, "b" * 40)
            submodule = Path(tmp) / "submodule"
            submodule.mkdir()
            (submodule / "extra.go").write_bytes(body)
            with self.assertRaises(IntegrityError):
                source.verify_official_tree(tmp, tree, "b" * 40)
            (submodule / "extra.go").unlink()
            path.write_bytes(body + b"\n")
            with self.assertRaises(IntegrityError):
                source.verify_official_tree(tmp, tree, "b" * 40)

    def test_selected_lock_accepts_new_version_and_requires_current_source(self):
        pin = official_pin()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selection.json"
            path.write_text(json.dumps({"format": "flr-sing-box-selection-v1",
                                        "source_commit": "c" * 40, "source_pin": pin}))
            self.assertEqual(source.load_selected_pin(PIN, tmp, "c" * 40), pin)
            with self.assertRaises(ValueError):
                source.load_selected_pin(PIN, tmp, "d" * 40)
            pin["patch"] = dict(pin["patch"], manifest_sha256="0" * 64)
            path.write_text(json.dumps({"format": "flr-sing-box-selection-v1",
                                        "source_commit": "c" * 40, "source_pin": pin}))
            with self.assertRaises(ValueError):
                source.load_selected_pin(PIN, tmp, "c" * 40)
