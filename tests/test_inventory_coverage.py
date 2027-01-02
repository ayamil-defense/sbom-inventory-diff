"""Synthetic coverage diagnostics preserve existing comparison semantics."""
import json
import unittest
import sbom_compare as m
from test_compare import bom, comp
import test_report_options as opts

class Coverage(unittest.TestCase):
    def test_counts_all_occurrences_and_effective_versions(self):
        rows=[comp(),comp(),{'type':'library','name':'not-versioned'}, {'type':'library','name':'p','purl':'pkg:pypi/p@1'}, {'type':'library','name':'q','purl':'pkg:pypi/q'}]
        self.assertEqual(m.inventory_coverage(m.inventory(bom(rows))),dict(occurrences=5,identities=4,identity_version_pairs=4,purl_occurrences=2,coordinate_occurrences=3,missing_version_occurrences=2,purl_missing_version_occurrences=1,duplicate_occurrences=1))

    def test_empty(self):
        self.assertTrue(all(x==0 for x in m.inventory_coverage({}).values()))

    def test_cli_summary_redaction_and_match(self):
        doc=bom([{'type':'library','name':'internal-demo'}])
        result=opts.ReportOptionTests().run_pair(doc,doc,'--inventory-coverage','--summary-only','--format','json')
        self.assertEqual(result.returncode,0)
        data=json.loads(result.stdout)
        self.assertEqual(data['inventory_coverage']['after']['missing_version_occurrences'],1)
        self.assertNotIn('internal-demo',result.stdout)

    def test_cli_text(self):
        doc=bom([comp()])
        result=opts.ReportOptionTests().run_pair(doc,doc,'--inventory-coverage')
        self.assertEqual(result.returncode,0)
        self.assertIn('before inventory coverage: occurrences=1',result.stdout)

    def test_coverage_diff_does_not_override_default_status(self):
        x,y=bom([comp()]),bom([comp(),comp()])
        result=opts.ReportOptionTests().run_pair(x,y,'--inventory-coverage','--format','json')
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout)['inventory_coverage']['after']['duplicate_occurrences'],1)
