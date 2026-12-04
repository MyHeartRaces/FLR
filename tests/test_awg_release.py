import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ci'))

import awg_release as awg
from engine_releases import Incompatible, IntegrityError


class AWGReleaseRevision(unittest.TestCase):
    def test_numeric_revision_is_accepted_at_official_source_boundary(self):
        api = Mock()
        api.json.return_value = {}
        with self.assertRaisesRegex(IntegrityError, 'tag commit unavailable'):
            awg.source(api, awg.MODULE_REPO, 'v3.1.20261113-02', {})
        api.json.assert_called_once_with(awg.MODULE_REPO + '/commits/v3.1.20261113-02')

    def test_numeric_tools_revision_is_checked_at_official_source_boundary(self):
        api = Mock()
        api.json.return_value = {}
        with self.assertRaisesRegex(IntegrityError, 'tag commit unavailable'):
            awg.source(api, awg.TOOLS_REPO, 'v3.1.20261113-02', {})
        api.json.assert_called_once_with(awg.TOOLS_REPO + '/commits/v3.1.20261113-02')

    def test_numeric_revisions_are_sorted_and_checked_for_uapi_compatibility(self):
        api = Mock()
        api.json.return_value = [{'name': tag} for tag in (
            'v3.1.20261113', 'v3.1.20261113-02', 'v9.0.0-rc1',
            'v3.1.20261113-10', 'v3.1.20261112-99',
        )]
        tools_tag = 'v3.1.20261113'

        def source(api, repo, tag, cache):
            uapi = {'field': 2 if tag.endswith('-10') else 1}
            return {'tag_name': tag, 'uapi': uapi}

        with patch.object(awg, 'source', side_effect=source) as verified_source:
            module, tools, rejected = awg.resolve_pair(api, [{'tag_name': tools_tag}])

        self.assertEqual(module['tag_name'], 'v3.1.20261113-02')
        self.assertEqual(tools['tag_name'], tools_tag)
        self.assertEqual([item['module'] for item in rejected], ['v3.1.20261113-10'])
        self.assertIn('UAPI indices disagree', rejected[0]['reason'])
        module_tags = [call.args[2] for call in verified_source.call_args_list
                       if call.args[1] == awg.MODULE_REPO]
        self.assertEqual(module_tags, ['v3.1.20261113-10', 'v3.1.20261113-02'])

    def test_package_version_normalizes_only_numeric_revision(self):
        self.assertEqual(awg.awg_package_version('3.1.20261113-02'), '3.1.20261113.2')
        self.assertEqual(awg.awg_package_version('3.1.20261113'), '3.1.20261113')
        self.assertGreater(awg.awg_version('v3.1.20261113-00'), awg.awg_version('v3.1.20261113'))
        for suffix in ('-', '-rc1', '-beta', '-01-note', '-2/3', '-０２'):
            with self.subTest(suffix=suffix), self.assertRaises(Incompatible):
                awg.awg_version('v3.1.20261113' + suffix)
