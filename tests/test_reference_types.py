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


def ref(kind, **fields):
    return dict(type=kind, url='https://example.invalid', **fields)


class ReferenceTypeReview(unittest.TestCase):
    def compare(self, left, right, *flags, fmt='json'):
        with tempfile.TemporaryDirectory() as temp:
            paths = [Path(temp) / name for name in ('before.json', 'after.json')]
            for path, content in zip(paths, (left, right)):
                path.write_text(json.dumps(content), encoding='utf-8')
            p = subprocess.run([sys.executable, app.__file__, *map(str, paths),
                                '--format', fmt, *flags], capture_output=True, text=True)
            self.assertEqual('', p.stderr)
            return p.returncode, json.loads(p.stdout) if fmt == 'json' else p.stdout

    def test_changes_are_opt_in(self):
        left = doc(comp(externalReferences=[ref('vcs')]))
        right = doc(comp(externalReferences=[ref('vcs'), ref('documentation')]))
        self.assertEqual(0, self.compare(left, right)[0])
        code, report = self.compare(left, right, '--reference-types')
        self.assertEqual((1, 'different'), (code, report['status']))
        self.assertEqual(report['reference_types']['changes'][0]['after_variants'],
                         [{'occurrences': 1, 'types': [{'type': 'documentation', 'count': 1}, {'type': 'vcs', 'count': 1}]}])

    def test_duplicate_type_counts_are_preserved(self):
        left = doc(comp(externalReferences=[ref('vcs')]))
        right = doc(comp(externalReferences=[ref('vcs'), ref('vcs')]))
        code, report = self.compare(left, right, '--reference-types')
        self.assertEqual(code, 1)
        self.assertEqual(report['reference_types']['changes'][0]['after_variants'][0]['types'][0]['count'], 2)

    def test_order_independent(self):
        left = doc(comp(externalReferences=[ref('vcs'), ref('documentation')]))
        right = doc(comp(externalReferences=[ref('documentation'), ref('vcs')]))
        self.assertEqual(0, self.compare(left, right, '--reference-types')[0])

    def test_urls_and_auxiliary_fields_are_ignored(self):
        left = doc(comp(externalReferences=[dict(type='vcs',url='https://example.invalid/old')]))
        right = doc(comp(externalReferences=[dict(type='vcs',url='https://example.invalid/NEW',comment='private commentary')]))
        code, report = self.compare(left, right, '--reference-types')
        self.assertEqual(0, code)
        self.assertNotIn('example.invalid', json.dumps(report))
        self.assertNotIn('private commentary', json.dumps(report))

    def test_nested_repeated_uncovered_variants(self):
        left = doc(comp('parent', components=[comp()]), comp(externalReferences=[ref('vcs')]))
        right = doc(comp('parent', components=[comp(externalReferences=[ref('vcs')])]), comp(externalReferences=[ref('vcs')]))
        code, report = self.compare(left, right, '--reference-types')
        self.assertEqual(1, code)
        evidence = report['reference_types']
        self.assertEqual((2, 1), (evidence['shared_pairs'], evidence['covered_pairs']))
        self.assertEqual([], evidence['changes'][0]['before_variants'][0]['types'])

    def test_absent_and_empty_equivalent(self):
        code, report = self.compare(doc(comp()), doc(comp(externalReferences=[])), '--reference-types')
        self.assertEqual(0, code)
        self.assertEqual(0, report['reference_types']['covered_pairs'])

    def test_invalid_and_limits(self):
        for bad in (None, {}, [None], [{}], [{'type':None}], [{'type':' '}], [{'type':'a'*1025}]):
            with self.subTest(bad=repr(bad)[:100]):
                code, report = self.compare(doc(comp()), doc(comp(externalReferences=bad)), '--reference-types')
                self.assertEqual((2, 'incomplete'), (code, report['status']))
        with patch.object(app, 'MAX_REFERENCES', 1):
            with self.assertRaises(ValueError):
                app.reference_type_inventory(doc(comp(externalReferences=[ref('vcs'), ref('vcs')])))

    def test_summary_counts_only_and_combined_options(self):
        left = doc(comp('PrivatePackage', externalReferences=[ref('PrivateType')]))
        right = doc(comp('PrivatePackage', externalReferences=[ref('vcs')]))
        for fmt in ('text', 'json'):
            code, report = self.compare(left, right, '--reference-types', '--licenses', '--containment', '--summary-only', fmt=fmt)
            self.assertEqual(1, code)
            self.assertNotIn('Private', str(report))
            self.assertNotIn('vcs', str(report))
            if fmt == 'json':
                self.assertEqual(report['reference_types'], {'count':1,'covered_pairs':1,'shared_pairs':1})
            else:
                self.assertIn('reference type changes: 1/1', report)
