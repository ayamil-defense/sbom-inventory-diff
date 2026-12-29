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


def prop(kind, **fields):
    return dict(name=kind, value='synthetic', **fields)


class PropertyNameReview(unittest.TestCase):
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
        left = doc(comp(properties=[prop('vcs')]))
        right = doc(comp(properties=[prop('vcs'), prop('documentation')]))
        self.assertEqual(0, self.compare(left, right)[0])
        code, report = self.compare(left, right, '--property-names')
        self.assertEqual((1, 'different'), (code, report['status']))
        self.assertEqual(report['property_names']['changes'][0]['after_variants'],
                         [{'occurrences': 1, 'names': [{'name': 'documentation', 'count': 1}, {'name': 'vcs', 'count': 1}]}])

    def test_duplicate_name_counts_are_preserved(self):
        left = doc(comp(properties=[prop('vcs')]))
        right = doc(comp(properties=[prop('vcs'), prop('vcs')]))
        code, report = self.compare(left, right, '--property-names')
        self.assertEqual(code, 1)
        self.assertEqual(report['property_names']['changes'][0]['after_variants'][0]['names'][0]['count'], 2)

    def test_order_independent(self):
        left = doc(comp(properties=[prop('vcs'), prop('documentation')]))
        right = doc(comp(properties=[prop('documentation'), prop('vcs')]))
        self.assertEqual(0, self.compare(left, right, '--property-names')[0])

    def test_values_and_auxiliary_fields_are_ignored(self):
        left = doc(comp(properties=[dict(name='vcs',value='secret-old')]))
        right = doc(comp(properties=[dict(name='vcs',value='secret-new',comment='private commentary')]))
        code, report = self.compare(left, right, '--property-names')
        self.assertEqual(0, code)
        self.assertNotIn('secret-', json.dumps(report))
        self.assertNotIn('private commentary', json.dumps(report))

    def test_values_omitted_even_on_detected_drift(self):
        left = doc(comp(properties=[dict(name='old', value='private-old-value')]))
        right = doc(comp(properties=[dict(name='new', value='private-new-value')]))
        code, report = self.compare(left, right, '--property-names')
        self.assertEqual(1, code)
        self.assertNotIn('private-', json.dumps(report))
        self.assertEqual(1, report['property_names']['count'])

    def test_nested_repeated_uncovered_variants(self):
        left = doc(comp('parent', components=[comp()]), comp(properties=[prop('vcs')]))
        right = doc(comp('parent', components=[comp(properties=[prop('vcs')])]), comp(properties=[prop('vcs')]))
        code, report = self.compare(left, right, '--property-names')
        self.assertEqual(1, code)
        evidence = report['property_names']
        self.assertEqual((2, 1), (evidence['shared_pairs'], evidence['covered_pairs']))
        self.assertEqual([], evidence['changes'][0]['before_variants'][0]['names'])

    def test_absent_and_empty_equivalent(self):
        code, report = self.compare(doc(comp()), doc(comp(properties=[])), '--property-names')
        self.assertEqual(0, code)
        self.assertEqual(0, report['property_names']['covered_pairs'])

    def test_invalid_and_limits(self):
        for bad in (None, {}, [None], [{}], [{'name':None}], [{'name':' '}], [{'name':'a'*1025}]):
            with self.subTest(bad=repr(bad)[:100]):
                code, report = self.compare(doc(comp()), doc(comp(properties=bad)), '--property-names')
                self.assertEqual((2, 'incomplete'), (code, report['status']))
        with patch.object(app, 'MAX_PROPERTIES', 1):
            with self.assertRaises(ValueError):
                app.property_name_inventory(doc(comp(properties=[prop('vcs'), prop('vcs')])))

    def test_unshared_invalid_name_is_not_silently_ignored(self):
        self.assertEqual(2, self.compare(doc(comp()), doc(comp(), comp('added', properties=[{}])), '--property-names')[0])
        self.assertEqual(1, self.compare(doc(comp()), doc(comp(), comp('added', properties=[{}])))[0])

    def test_metadata_root_is_excluded(self):
        left = doc(comp())
        right = doc(comp())
        left['metadata'] = {'component': comp(properties=[prop('old')])}
        right['metadata'] = {'component': comp(properties=[prop('new')])}
        code, report = self.compare(left, right, '--property-names')
        self.assertEqual(0, code)
        self.assertEqual(0, report['property_names']['covered_pairs'])

    def test_summary_counts_only_and_combined_options(self):
        left = doc(comp('PrivatePackage', properties=[prop('PrivateType')]))
        right = doc(comp('PrivatePackage', properties=[prop('vcs')]))
        for fmt in ('text', 'json'):
            code, report = self.compare(left, right, '--property-names', '--licenses', '--containment', '--summary-only', fmt=fmt)
            self.assertEqual(1, code)
            self.assertNotIn('Private', str(report))
            self.assertNotIn('vcs', str(report))
            if fmt == 'json':
                self.assertEqual(report['property_names'], {'count':1,'covered_pairs':1,'shared_pairs':1})
            else:
                self.assertIn('property name changes: 1/1', report)
