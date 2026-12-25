import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).resolve().parents[1] / 'sbom_compare.py'


def component(name='demo', version='1', **fields):
    return dict(type='library', name=name, version=version, **fields)


class SupplierReview(unittest.TestCase):
    def run_pair(self, before, after, *flags, fmt='json'):
        with tempfile.TemporaryDirectory() as temp:
            paths = [Path(temp) / f'{side}.json' for side in ('before', 'after')]
            for path, components in zip(paths, (before, after)):
                path.write_text(json.dumps(dict(bomFormat='CycloneDX', specVersion='1.6',
                                               version=1, components=components)), encoding='utf-8')
            p = subprocess.run([sys.executable, str(CLI), *map(str, paths), '--format', fmt,
                                *flags], capture_output=True, text=True, check=False)
            self.assertEqual(p.stderr, '')
            return p.returncode, json.loads(p.stdout) if fmt == 'json' else p.stdout

    def test_name_change_is_opt_in(self):
        before, after = [component(supplier={'name': 'Vendor A'})], [component(supplier={'name': 'Vendor B'})]
        code, report = self.run_pair(before, after)
        self.assertEqual((code, report['status']), (0, 'match'))
        self.assertNotIn('suppliers', report)
        code, report = self.run_pair(before, after, '--suppliers')
        self.assertEqual((code, report['status']), (1, 'different'))
        self.assertEqual(report['suppliers']['changes'][0]['after_suppliers'], [{'name': 'Vendor B', 'count': 1}])

    def test_nested_unattributed_occurrence_is_counted(self):
        parent = component(name='parent', components=[component()])
        before = [parent, component(supplier={'name': 'Vendor A'})]
        after = [parent, component(supplier={'name': 'Vendor A'}), component(supplier={'name': 'Vendor A'})]
        code, report = self.run_pair(before, after, '--suppliers')
        self.assertEqual(code, 1)
        evidence = report['suppliers']
        self.assertEqual((evidence['shared_pairs'], evidence['covered_pairs']), (2, 1))
        self.assertEqual(evidence['changes'][0]['before_suppliers'],
                         [{'name': None, 'count': 1}, {'name': 'Vendor A', 'count': 1}])

    def test_contacts_and_urls_are_ignored(self):
        before = [component(supplier={'name': 'Vendor A', 'url': ['https://example.invalid']})]
        after = [component(supplier={'name': 'Vendor A', 'contact': [{'name': 'Private Name'}]})]
        code, report = self.run_pair(before, after, '--suppliers')
        self.assertEqual(code, 0)
        self.assertEqual(report['suppliers']['count'], 0)
        self.assertNotIn('Private Name', json.dumps(report))

    def test_new_versions_are_inventory_changes_not_supplier_changes(self):
        code, report = self.run_pair([component(supplier={'name': 'Vendor A'})],
                                     [component(version='2', supplier={'name': 'Vendor B'})], '--suppliers')
        self.assertEqual(code, 1)
        self.assertEqual(report['suppliers']['shared_pairs'], 0)

    def test_missing_vs_unnamed_has_no_evidence(self):
        code, report = self.run_pair([component()], [component(supplier={})], '--suppliers')
        self.assertEqual(code, 0)
        self.assertEqual(report['suppliers']['covered_pairs'], 0)

    def test_rejects_bad_evidence_without_echoing_input(self):
        for supplier in (None, [], {'name': None}, {'name': ' '}, {'name': 'a' * 1025}, {'name': '\nsecret'}):
            with self.subTest(supplier=supplier):
                code, report = self.run_pair([component()], [component(supplier=supplier)], '--suppliers')
                self.assertEqual((code, report['status']), (2, 'incomplete'))
                self.assertNotIn('secret', report['reason'])

    def test_summary_omits_evidence_and_identifiers_in_both_formats(self):
        before, after = [component()], [component(supplier={'name': 'Very Private Supplier'})]
        for fmt in ('text', 'json'):
            code, report = self.run_pair(before, after, '--suppliers', '--summary-only', fmt=fmt)
            self.assertEqual(code, 1)
            self.assertNotIn('Very Private Supplier', str(report))
            self.assertNotIn('demo', str(report))
            if fmt == 'json':
                self.assertEqual(report['suppliers'], {'count': 1, 'shared_pairs': 1, 'covered_pairs': 1})
            else:
                self.assertIn('supplier changes: 1/1', report)

    def test_name_matching_is_exact(self):
        code, _ = self.run_pair([component(supplier={'name': 'Vendor A'})],
                                [component(supplier={'name': 'vendor a'})], '--suppliers')
        self.assertEqual(code, 1)
