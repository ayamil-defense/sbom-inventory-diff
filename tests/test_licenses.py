import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import sbom_compare as app


def comp(name='demo', **fields):
    return dict(type='library', name=name, version='1', **fields)


def doc(*rows):
    return dict(bomFormat='CycloneDX', specVersion='1.6', version=1, components=list(rows))


def lic(**fields):
    return {'license': fields}


class LicenseEvidenceReview(unittest.TestCase):
    def compare(self, left, right, *flags, fmt='json'):
        with tempfile.TemporaryDirectory() as temp:
            paths = [Path(temp) / name for name in ('before.json', 'after.json')]
            for path, content in zip(paths, (left, right)):
                path.write_text(json.dumps(content), encoding='utf-8')
            p = subprocess.run([sys.executable, app.__file__, *map(str, paths),
                                '--format', fmt, *flags], capture_output=True, text=True)
            self.assertEqual('', p.stderr)
            return p.returncode, json.loads(p.stdout) if fmt == 'json' else p.stdout

    def test_declared_id_change_is_opt_in(self):
        left = doc(comp(licenses=[lic(id='MIT')]))
        right = doc(comp(licenses=[lic(id='Apache-2.0')]))
        self.assertEqual(0, self.compare(left, right)[0])
        code, report = self.compare(left, right, '--licenses')
        self.assertEqual((1, 'different'), (code, report['status']))
        self.assertEqual(report['licenses']['changes'][0]['after_variants'],
                         [{'count': 1, 'declarations': [{'kind': 'id', 'value': 'Apache-2.0'}]}])

    def test_names_and_expression_are_distinct_declarations(self):
        left = doc(comp(licenses=[lic(name='MIT')]))
        right = doc(comp(licenses=[{'expression': 'MIT'}]))
        self.assertEqual(1, self.compare(left, right, '--licenses')[0])

    def test_order_and_redundant_declarations_are_ignored(self):
        left = doc(comp(licenses=[lic(id='MIT'), lic(id='BSD-3-Clause')]))
        right = doc(comp(licenses=[lic(id='BSD-3-Clause'), lic(id='MIT'), lic(id='MIT')]))
        self.assertEqual(0, self.compare(left, right, '--licenses')[0])

    def test_auxiliary_metadata_is_not_compared(self):
        left = doc(comp(licenses=[lic(id='MIT', url='https://example.invalid', text={'content':'private'})]))
        right = doc(comp(licenses=[lic(id='MIT', acknowledgement='declared')]))
        code, report = self.compare(left, right, '--licenses')
        self.assertEqual(code, 0)
        self.assertNotIn('private', json.dumps(report))

    def test_repeated_nested_missing_variants_and_coverage(self):
        left = doc(comp('parent', components=[comp()]), comp(licenses=[lic(id='MIT')]))
        right = doc(comp('parent', components=[comp(licenses=[lic(id='MIT')])]), comp(licenses=[lic(id='MIT')]))
        code, report = self.compare(left, right, '--licenses')
        self.assertEqual(code, 1)
        self.assertEqual(report['licenses']['covered_pairs'], 1)
        self.assertEqual(report['licenses']['shared_pairs'], 2)
        self.assertEqual(report['licenses']['changes'][0]['before_variants'][0]['declarations'], [])

    def test_missing_and_empty_declarations_equivalent(self):
        code, report = self.compare(doc(comp()), doc(comp(licenses=[])), '--licenses')
        self.assertEqual(code, 0)
        self.assertEqual(report['licenses']['covered_pairs'], 0)

    def test_invalid_shapes_and_bounded_entries(self):
        for bad in (None, {}, [None], [{}], [{'license':{}, 'expression':'MIT'}], [lic(id=None)],
                    [lic(id='MIT', name='MIT')], [{'expression':' ' }], [lic(name='a'*1025)]):
            with self.subTest(bad=repr(bad)[:100]):
                code, report = self.compare(doc(comp()), doc(comp(licenses=bad)), '--licenses')
                self.assertEqual((2, 'incomplete'), (code, report['status']))
        with patch.object(app, 'MAX_LICENSES', 1):
            with self.assertRaises(ValueError):
                app.license_inventory(doc(comp(licenses=[lic(id='MIT'), lic(id='MIT')])))

    def test_summary_only_counts_and_combines_modes(self):
        left = doc(comp(licenses=[lic(name='Private Example')]))
        right = doc(comp(licenses=[lic(id='MIT')]))
        for fmt in ('text', 'json'):
            code, report = self.compare(left, right, '--licenses', '--suppliers', '--containment', '--summary-only', fmt=fmt)
            self.assertEqual(code, 1)
            self.assertNotIn('Private Example', str(report))
            self.assertNotIn('MIT', str(report))
            if fmt == 'json':
                self.assertEqual(report['licenses'], {'count':1,'covered_pairs':1,'shared_pairs':1})
            else:
                self.assertIn('license declaration changes: 1/1', report)
