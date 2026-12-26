import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import sbom_compare as app


def comp(name, **fields):
    return dict(type='library', name=name, version='1', **fields)


def doc(*rows):
    return dict(bomFormat='CycloneDX', specVersion='1.6', version=1, components=list(rows))


class ContainmentReview(unittest.TestCase):
    def compare(self, left, right, *flags, fmt='json'):
        with tempfile.TemporaryDirectory() as temp:
            paths = [Path(temp) / name for name in ('before.json', 'after.json')]
            for path, content in zip(paths, (left, right)):
                path.write_text(json.dumps(content), encoding='utf-8')
            p = subprocess.run([sys.executable, app.__file__, *map(str, paths),
                                '--format', fmt, *flags], capture_output=True, text=True)
            self.assertEqual('', p.stderr)
            return p.returncode, json.loads(p.stdout) if fmt == 'json' else p.stdout

    def test_parent_move_is_opt_in(self):
        left = doc(comp('a', components=[comp('b')]), comp('c'))
        right = doc(comp('a'), comp('c', components=[comp('b')]))
        self.assertEqual(0, self.compare(left, right)[0])
        code, report = self.compare(left, right, '--containment')
        self.assertEqual((1, 'different'), (code, report['status']))
        self.assertEqual({'added': 1, 'removed': 1, 'count_changed': 0}, report['containment']['counts'])

    def test_top_level_promotion_reports_null_parent(self):
        left = doc(comp('a', components=[comp('b')]))
        right = doc(comp('a'), comp('b'))
        code, report = self.compare(left, right, '--containment')
        self.assertEqual(1, code)
        self.assertIsNone(report['containment']['changes']['added'][0]['parent'])

    def test_repeated_children_and_parents_counted(self):
        left = doc(comp('a', components=[comp('b')]), comp('a', components=[comp('b')]))
        right = doc(comp('a', components=[comp('b'), comp('b'), comp('b')]), comp('a'))
        code, report = self.compare(left, right, '--containment')
        self.assertEqual(1, code)
        row, = report['containment']['changes']['count_changed']
        self.assertEqual((2, 3), (row['before_count'], row['after_count']))

    def test_order_and_reference_labels_do_not_affect_topology(self):
        left = doc(comp('a', components=[comp('b'), comp('c', **{'bom-ref': 'one'})]))
        right = doc(comp('a', components=[comp('c', **{'bom-ref': 'two'}), comp('b')]))
        self.assertEqual(0, self.compare(left, right, '--containment')[0])

    def test_only_direct_parent_edge_is_counted(self):
        rows = app.containment_inventory(doc(comp('a', components=[comp('b', components=[comp('c')])])))
        self.assertEqual(3, sum(rows.values()))
        root, parent, child = map(app.identity, [comp('a'), comp('b'), comp('c')])
        self.assertNotIn((root, child), rows)
        self.assertIn((parent, child), rows)

    def test_summary_hides_identifiers_even_when_combining_flags(self):
        left, right = doc(comp('PrivateParent', components=[comp('PrivateChild')])), doc(comp('PrivateParent'), comp('PrivateChild'))
        for fmt in ('text', 'json'):
            code, report = self.compare(left, right, '--containment', '--occurrences', '--scopes', '--summary-only', fmt=fmt)
            self.assertEqual(1, code)
            self.assertNotIn('Private', str(report))
            if fmt == 'json':
                self.assertNotIn('changes', report['containment'])
            else:
                self.assertIn('containment added: 1', report)

    def test_malformed_and_bounded_tree(self):
        code, report = self.compare(doc(comp('a')), doc(comp('a', components={})), '--containment')
        self.assertEqual((2, 'incomplete'), (code, report['status']))
        with patch.object(app, 'MAX_DEPTH', 1):
            with self.assertRaises(ValueError):
                app.containment_inventory(doc(comp('a', components=[comp('b')])))
        with patch.object(app, 'MAX_COMPONENTS', 1):
            with self.assertRaises(ValueError):
                app.containment_inventory(doc(comp('a'), comp('b')))

    def test_metadata_root_is_not_nested_component(self):
        left = doc(comp('a'))
        right = dict(left, metadata={'component': comp('private-root', components=[comp('b')])})
        self.assertEqual(0, self.compare(left, right, '--containment')[0])
