import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import sbom_compare as app


def comp(name='demo', **fields):
    return dict(type='library', name=name, **fields)


def doc(*rows):
    return dict(bomFormat='CycloneDX', specVersion='1.6', version=1, components=list(rows))


PURL = 'pkg:pypi/demo'


class VersionEvidenceReview(unittest.TestCase):
    def compare(self, left, right, *flags, fmt='json'):
        with tempfile.TemporaryDirectory() as temp:
            paths = [Path(temp) / name for name in ('before.json', 'after.json')]
            for path, content in zip(paths, (left, right)):
                path.write_text(json.dumps(content), encoding='utf-8')
            p = subprocess.run([sys.executable, app.__file__, *map(str, paths),
                                '--format', fmt, *flags], capture_output=True, text=True)
            self.assertEqual('', p.stderr)
            return p.returncode, json.loads(p.stdout) if fmt == 'json' else p.stdout

    def test_loss_of_explicit_evidence_is_opt_in(self):
        before = doc(comp(version='1', purl=PURL+'@1'))
        after = doc(comp(purl=PURL+'@1'))
        self.assertEqual(0, self.compare(before, after)[0])
        self.assertNotIn('version_evidence', self.compare(before, after)[1])
        code, report = self.compare(before, after, '--version-evidence')
        self.assertEqual(1, code)
        evidence = report['version_evidence']
        self.assertEqual((1, 1, 1), (evidence['count'], evidence['shared_pairs'], evidence['covered_pairs']))
        self.assertEqual([{'explicit_version': '1', 'purl_version_raw': '1', 'occurrences': 1}],
                         evidence['changes'][0]['before_variants'])
        self.assertEqual([{'explicit_version': None, 'purl_version_raw': '1', 'occurrences': 1}],
                         evidence['changes'][0]['after_variants'])
        self.assertEqual({'before': 0, 'after': 0}, evidence['raw_disagreement_pairs'])

    def test_raw_version_disagreement_hidden_by_explicit_version(self):
        before = doc(comp(version='1', purl=PURL+'@1'))
        after = doc(comp(version='1', purl=PURL+'@2'))
        code, report = self.compare(before, after, '--version-evidence')
        self.assertEqual(1, code)
        self.assertEqual({'before': 0, 'after': 1}, report['version_evidence']['raw_disagreement_pairs'])
        self.assertEqual('2', report['version_evidence']['changes'][0]['after_variants'][0]['purl_version_raw'])

    def test_raw_disagreement_is_diagnostic_not_automatic_drift(self):
        before = doc(comp(version='1+build', purl=PURL+'@1%2Bbuild'))
        code, report = self.compare(before, before, '--version-evidence')
        self.assertEqual(0, code)
        evidence = report['version_evidence']
        self.assertEqual(0, evidence['count'])
        self.assertEqual({'before': 1, 'after': 1}, evidence['raw_disagreement_pairs'])

    def test_query_and_fragment_not_version_declarations(self):
        row = comp(version='1', purl=PURL+'?build=x@other#path@value')
        inventory = app.version_evidence_inventory(doc(row))
        self.assertEqual({('1', None): 1}, next(iter(inventory.values())))

    def test_nested_repeated_variants_and_reordering(self):
        a = comp(version='1', purl=PURL)
        b = comp(purl=PURL+'@1')
        before = doc(comp('parent', components=[a]), b)
        after = doc(b, comp('parent', components=[a]))
        self.assertEqual(0, self.compare(before, after, '--version-evidence')[0])
        code, report = self.compare(before, doc(comp('parent', components=[b]), b), '--version-evidence')
        self.assertEqual(1, code)
        evidence = report['version_evidence']
        self.assertEqual((2, 1), (evidence['shared_pairs'], evidence['covered_pairs']))
        self.assertEqual([{'explicit_version': None, 'purl_version_raw': '1', 'occurrences': 2}],
                         evidence['changes'][0]['after_variants'])

    def test_duplicate_raw_disagreements_count_once_per_shared_pair(self):
        a = comp(version='1', purl=PURL+'@2')
        code, report = self.compare(doc(a, a), doc(a), '--version-evidence')
        self.assertEqual(1, code)
        self.assertEqual({'before': 1, 'after': 1}, report['version_evidence']['raw_disagreement_pairs'])

    def test_absent_version_pairs_not_covered(self):
        before, after = doc(comp()), doc(comp(), comp())
        code, report = self.compare(before, after, '--version-evidence')
        self.assertEqual(0, code)
        evidence = report['version_evidence']
        self.assertEqual((0,1,0), (evidence['count'], evidence['shared_pairs'], evidence['covered_pairs']))

    def test_unshared_versions_and_root_metadata_not_compared(self):
        left = doc(comp(version='1', purl=PURL+'@2'))
        right = doc(comp(version='3', purl=PURL+'@4'))
        left['metadata'] = {'component': comp(version='1')}
        right['metadata'] = {'component': comp(version='2')}
        code, report = self.compare(left, right, '--version-evidence')
        self.assertEqual(1, code)
        evidence = report['version_evidence']
        self.assertEqual((0,0,0), (evidence['count'], evidence['shared_pairs'], evidence['covered_pairs']))
        self.assertEqual({'before': 0, 'after': 0}, evidence['raw_disagreement_pairs'])

    def test_malformed_raw_shape_remains_incomplete(self):
        for row in (comp(purl=PURL+'@'), comp(purl=PURL+'@1@2'), comp(version=None), comp(purl=PURL+'@u v')):
            with self.subTest(row=row):
                self.assertEqual(2, self.compare(doc(comp()), doc(row), '--version-evidence')[0])

    def test_summary_omits_identifiers_and_declarations_and_combines(self):
        before = doc(comp('PrivatePackage', version='private-1', purl=PURL+'@private-1'))
        after = doc(comp('PrivatePackage', version='private-1', purl=PURL+'@private-2'))
        for fmt in ('text','json'):
            code, result = self.compare(before, after, '--summary-only', '--version-evidence', '--property-names', fmt=fmt)
            self.assertEqual(1, code)
            self.assertNotIn('private-', str(result))
            self.assertNotIn('PrivatePackage', str(result))
            self.assertNotIn(PURL, str(result))
            if fmt == 'json':
                self.assertEqual({'count':1,'covered_pairs':1,'shared_pairs':1,
                                  'raw_disagreement_pairs': {'before':0,'after':1}},
                                 result['version_evidence'])
            else:
                self.assertIn('version evidence changes: 1/1', result)
