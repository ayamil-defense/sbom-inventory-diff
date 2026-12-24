"""Synthetic runtime-scope comparison and CLI regression tests."""
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import sbom_compare as m
from test_compare import ROOT, bom, comp


def compare(old, new):
    return m.scope_diff(m.scope_inventory(old), m.scope_inventory(new))


class ScopeTests(unittest.TestCase):
    def run_pair(self, old, new, *flags):
        with TemporaryDirectory() as tmp:
            a, b = Path(tmp)/'private-baseline.json', Path(tmp)/'private-release.json'
            a.write_text(json.dumps(old), encoding='utf-8')
            b.write_text(json.dumps(new), encoding='utf-8')
            return subprocess.run([sys.executable, str(ROOT/'sbom_compare.py'),
                                   str(a), str(b), *flags], capture_output=True, text=True)

    def test_same_version_change_is_opt_in(self):
        old, new = bom([comp(scope='excluded')]), bom([comp(scope='required')])
        baseline = self.run_pair(old, new, '--format', 'json')
        self.assertEqual(baseline.returncode, 0)
        self.assertNotIn('scopes', json.loads(baseline.stdout))
        changed = self.run_pair(old, new, '--scopes', '--format', 'json')
        self.assertEqual(changed.returncode, 1)
        report = json.loads(changed.stdout)
        self.assertEqual(report['counts'], {'added': 0, 'removed': 0, 'version_changed': 0})
        self.assertEqual(report['scopes'], {'count': 1, 'shared_pairs': 1, 'changes': [{
            'identity': ['coordinates', 'library', '', 'widget'], 'version': '1',
            'before_scopes': {'required': 0, 'optional': 0, 'excluded': 1},
            'after_scopes': {'required': 1, 'optional': 0, 'excluded': 0}}]})

    def test_default_required_all_supported_versions(self):
        for version in ('1.4', '1.5', '1.6', '1.7'):
            with self.subTest(version=version):
                old, new = bom([comp()], version), bom([comp(scope='required')], version)
                self.assertEqual(compare(old, new), {'count': 0, 'shared_pairs': 1, 'changes': []})

    def test_occurrence_distribution_and_order(self):
        old = bom([comp(scope='required'), comp(scope='optional'), comp(scope='optional')])
        new = bom([comp(), comp(scope='required'), comp(scope='optional')])
        report = compare(old, new)
        self.assertEqual(report['count'], 1)
        self.assertEqual(report['changes'][0]['before_scopes']['optional'], 2)
        self.assertEqual(report['changes'][0]['after_scopes']['required'], 2)
        self.assertEqual(compare(bom(old['components'][::-1]), new), report)
        self.assertEqual(compare(old, bom(new['components'][::-1])), report)
        self.assertEqual(compare(bom([comp()]), bom([comp(), comp()]))['count'], 1)

    def test_nested_purl_null_version(self):
        row = {'type': 'library', 'name': 'nested', 'purl': 'pkg:generic/nested?mode=test'}
        old = bom([comp('parent', components=[{**row, 'scope': 'optional'}])])
        new = bom([comp('parent', components=[{**row, 'scope': 'excluded'}])])
        changed = compare(old, new)
        self.assertEqual(changed['shared_pairs'], 2)
        self.assertEqual(changed['changes'][0]['identity'], ['purl', 'pkg:generic/nested?mode=test'])
        self.assertIsNone(changed['changes'][0]['version'])

    def test_only_exact_shared_pairs(self):
        old = bom([comp('removed', scope='required'), comp('upgraded', '1', scope='optional')])
        new = bom([comp('added', scope='optional'), comp('upgraded', '2', scope='excluded')])
        self.assertEqual(compare(old, new), {'count': 0, 'shared_pairs': 0, 'changes': []})
        self.assertEqual(self.run_pair(old, new, '--scopes').returncode, 1)

    def test_metadata_excluded(self):
        old, new = bom([comp()]), bom([comp()])
        old['metadata'] = {'component': comp('application', scope='optional')}
        new['metadata'] = {'component': comp('application', scope='invalid')}
        self.assertEqual(compare(old, new)['count'], 0)

    def test_invalid_scope_rejected_even_when_not_shared(self):
        candidate = bom([comp()])
        for bad in (None, '', ' Required', 'Required', 'runtime', [], {}, 1, False):
            with self.subTest(scope=bad):
                base = bom([comp('private-invalid-component', scope=bad)])
                self.assertEqual(self.run_pair(base, candidate).returncode, 1)
                checked = self.run_pair(base, candidate, '--scopes', '--format', 'json')
                self.assertEqual(checked.returncode, 2)
                self.assertEqual(json.loads(checked.stdout)['status'], 'incomplete')
                self.assertNotIn('private-invalid-component', checked.stdout + checked.stderr)

    def test_component_budget_in_scope_mode(self):
        with patch.object(m, 'MAX_COMPONENTS', 1), self.assertRaises(ValueError):
            m.scope_inventory(bom([comp(components=[comp('child')])]))

    def test_combined_summary_privacy_and_output(self):
        a = comp('private-name', 'private-version', scope='excluded', **{'bom-ref':'old-ref'})
        b = comp('private-name', 'private-version', scope='required', **{'bom-ref':'new-ref'})
        old, new = bom([a]), bom([b])
        old['dependencies'] = [{'ref': 'old-ref'}]
        new['dependencies'] = [{'ref': 'new-ref'}]
        flags = ('--dependencies', '--occurrences', '--hashes', '--scopes')
        for fmt in ('text', 'json'):
            result = self.run_pair(old, new, *flags, '--summary-only', '--format', fmt)
            self.assertEqual(result.returncode, 1)
            for private in ('private-name','private-version','old-ref','new-ref','private-baseline','private-release'):
                self.assertNotIn(private, result.stdout + result.stderr)
            if fmt == 'json':
                obj = json.loads(result.stdout)
                self.assertEqual(obj['scopes'], {'count': 1, 'shared_pairs': 1})
                self.assertEqual(obj['dependencies']['counts'], {'added': 0, 'removed': 0})
                self.assertEqual(obj['hashes']['count'], 0)
                self.assertEqual(obj['occurrences']['count'], 0)
            else:
                self.assertIn('scope changes: 1/1', result.stdout)
                self.assertNotIn('before_scopes', result.stdout)
        self.assertIn('scope changed:', self.run_pair(old, new, '--scopes').stdout)
        self.assertEqual(self.run_pair(old, new, '--scopes','--format','json').stdout,
                         self.run_pair(old, new, '--scopes','--format','json').stdout)

    def test_example_returns_expected_status(self):
        args = [sys.executable, str(ROOT/'sbom_compare.py'),
                str(ROOT/'examples/scopes-before.json'), str(ROOT/'examples/scopes-after.json')]
        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 0)
        result = subprocess.run(args+['--scopes', '--format','json'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['scopes']['count'], 1)


if __name__ == '__main__':
    unittest.main()
