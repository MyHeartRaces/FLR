import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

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
    def test_build_numbers_order_compiler_rebuilds_and_keep_the_same_inputs_stable(self):
        upstream = "9.2.3"
        builds = [(1, "1.27.4"), (1, "1.27.9"), (1, "1.27.10"), (1, "1.28.0"),
                  (1, "2.0.0"), (2, "1.27.4")]
        versions = [source.source_build_version(upstream, revision, compiler)
                    for revision, compiler in builds]
        self.assertEqual(versions[0], upstream + "-flr-random-sni.1001027004")
        packages = [source.package_version(version) for version in versions]
        numbers = [int(package.rsplit(".", 1)[1]) for package in packages]
        self.assertEqual(numbers, sorted(set(numbers)))
        self.assertEqual(source.source_build_version(upstream, *builds[0]), versions[0])
        for revision, compiler in [(0, "1.27.4"), (True, "1.27.4"), (1, "1.27rc1"),
                                   (1, "1.27.1000"), (1, "01.27.4")]:
            with self.subTest(revision=revision, compiler=compiler), self.assertRaises(ValueError):
                source.source_build_version(upstream, revision, compiler)

    def test_prepare_uses_the_compiler_version_and_current_recipe(self):
        pin = official_pin()
        identity = {key: pin[key] for key in ("upstream_version", "upstream_tag", "upstream_commit",
                                             "upstream_tree", "source_url")}
        ref = {**PIN, "recipe_revision": 1}
        api = mock.Mock()
        api.read.return_value = b"synthetic archive"
        with mock.patch.object(source, "resolve_latest_source", return_value=(identity, {})), \
                mock.patch.object(source.sing_box_patch, "extract_source", return_value=PROJECT), \
                mock.patch.object(source, "verify_official_tree"), \
                mock.patch.object(source.sing_box_patch, "load_patch", return_value=pin["patch"]), \
                mock.patch.object(source.sing_box_patch, "apply_patch", return_value=pin["patch"]):
            older, _, _ = source.prepare_latest_source(api, ref, "1.27.4", PROJECT, PROJECT)
            newer, _, _ = source.prepare_latest_source(api, ref, "1.27.5", PROJECT, PROJECT)
        self.assertEqual(older["recipe_revision"], 1)
        self.assertEqual(older["version"], "9.2.3-flr-random-sni.1001027004")
        self.assertEqual(newer["version"], "9.2.3-flr-random-sni.1001027005")
        self.assertEqual(newer["package_version"], "9.2.3.1001027005")
        with self.assertRaises(ValueError):
            source.validate_pin({**newer, "go_version": older["go_version"]})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selection.json"
            for selection in (newer, pin):
                path.write_text(json.dumps({"format": source.SELECTION_FORMAT, "source_commit": "c" * 40,
                                            "source_pin": selection}))
                self.assertEqual(source.load_selected_pin(ref, tmp), selection)
                if selection is newer:
                    self.assertEqual(source.load_selected_pin(ref, tmp, "c" * 40), selection)
                else:
                    with self.assertRaisesRegex(ValueError, "recipe"):
                        source.load_selected_pin(ref, tmp, "c" * 40)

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
