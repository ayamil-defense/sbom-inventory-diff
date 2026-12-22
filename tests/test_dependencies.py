import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import sbom_compare as tool

ROOT = Path(__file__).resolve().parents[1]


def graph(a='one', b='two', root='app', target=True):
    return {
        'bomFormat': 'CycloneDX', 'specVersion': '1.6',
        'metadata': {'component': {'type': 'application', 'name': 'release', 'bom-ref': root}},
        'components': [
            {'type': 'library', 'name': 'first', 'version': '1', 'bom-ref': a,
             'components': [{'type': 'library', 'name': 'second', 'version': '1', 'bom-ref': b}]},
        ],
        'dependencies': [{'ref': root, 'dependsOn': [a]}, {'ref': a, 'dependsOn': [b] if target else []}],
    }


class Dependencies(unittest.TestCase):
    def test_ref_renaming_and_order_not_drift(self):
        candidate = graph('fresh-a', 'fresh-b', 'fresh-app')
        candidate['dependencies'].reverse()
        self.assertEqual(tool.dependency_edges(graph()), tool.dependency_edges(candidate))

    def test_edge_removed_preserves_direction_and_scope(self):
        change = tool.edge_diff(tool.dependency_edges(graph()), tool.dependency_edges(graph(target=False)))
        self.assertEqual(change['added'], [])
        self.assertEqual(change['removed'], [{
            'from': {'scope': 'component', 'identity': ['coordinates', 'library', '', 'first'], 'version': '1'},
            'to': {'scope': 'component', 'identity': ['coordinates', 'library', '', 'second'], 'version': '1'}
        }])
        edge = next(edge for edge in tool.dependency_edges(graph()) if edge[0][0] == 'application')
        self.assertIsNone(edge[0][2])

    def test_unknown_and_duplicate_references_fail_closed(self):
        for bad in [
            [{'ref': 'unknown', 'dependsOn': []}],
            [{'ref': 'one', 'dependsOn': ['unknown']}],
            [{'ref': 'one', 'dependsOn': [['two']]}],
            [{'ref': 'one', 'dependsOn': ['two', 'two']}],
            [{'ref': 'one'}, {'ref': 'one'}],
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tool.dependency_edges({**graph(), 'dependencies': bad})

    def test_reject_reused_ref_or_same_identity_two_refs(self):
        for extra in [
            {'type': 'library', 'name': 'extra', 'bom-ref': 'one'},
            {'type': 'library', 'name': 'second', 'version': '1', 'bom-ref': 'other'},
        ]:
            document = graph()
            document['components'].append(extra)
            with self.assertRaises(ValueError):
                tool.dependency_edges(document)

    def test_explicit_empty_differs_from_missing(self):
        doc = graph()
        doc['dependencies'] = []
        self.assertEqual(tool.dependency_edges(doc), set())
        del doc['dependencies']
        with self.assertRaises(ValueError):
            tool.dependency_edges(doc)

    def test_edge_budget(self):
        with patch.object(tool, 'MAX_EDGES', 1), self.assertRaises(ValueError):
            tool.dependency_edges(graph())

    def test_cli_backward_compatibility_opt_in_and_determinism(self):
        with tempfile.TemporaryDirectory() as td:
            a, b = Path(td) / 'base file.json', Path(td) / 'candidate file.json'
            a.write_text(json.dumps(graph()), encoding='utf-8')
            b.write_text(json.dumps(graph(target=False)), encoding='utf-8')

            def run(*args):
                return subprocess.run([sys.executable, str(ROOT / 'sbom_compare.py'),
                                       str(a), str(b), *args], capture_output=True, text=True)

            baseline = run('--format', 'json')
            self.assertEqual(baseline.returncode, 0)
            self.assertNotIn('dependencies', json.loads(baseline.stdout))
            drift = run('--format', 'json', '--dependencies')
            self.assertEqual((drift.returncode, json.loads(drift.stdout)['dependencies']['counts']),
                             (1, {'added': 0, 'removed': 1}))
            self.assertEqual(run('--format', 'json', '--dependencies').stdout, drift.stdout)
            self.assertIn('dependency removed:', run('--dependencies').stdout)
            invalid = graph()
            del invalid['dependencies']
            b.write_text(json.dumps(invalid), encoding='utf-8')
            result = run('--format', 'json', '--dependencies')
            self.assertEqual((result.returncode, json.loads(result.stdout)['status']), (2, 'incomplete'))
            self.assertEqual(run('--format', 'json').returncode, 0)


if __name__ == '__main__':
    unittest.main()
