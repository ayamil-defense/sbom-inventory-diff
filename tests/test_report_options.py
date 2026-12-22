"""Synthetic regressions for multiplicity diffs and identifier-free summaries."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import sbom_compare as m
from test_compare import bom, comp, ROOT

class ReportOptionTests(unittest.TestCase):
    def run_pair(self, old, new, *flags):
        with TemporaryDirectory() as tmp:
            a,b = Path(tmp)/'private-baseline.json',Path(tmp)/'private-release.json'
            a.write_text(json.dumps(old), encoding='utf-8')
            b.write_text(json.dumps(new), encoding='utf-8')
            return subprocess.run([sys.executable,str(ROOT/'sbom_compare.py'),str(a),str(b),*flags],
                                  capture_output=True,text=True)

    def test_occurrences_count_duplicate_change(self):
        a = m.inventory(bom([comp()]))
        b = m.inventory(bom([comp(),comp()]))
        self.assertEqual(m.occurrence_diff(a,b),{'count':1,'changes':[
            {'identity':['coordinates','library','','widget'],'version':'1','before_count':1,'after_count':2}]})
        self.assertEqual(m.diff(a,b)['status'],'match')

    def test_occurrences_count_added_removed_null_version(self):
        a = m.inventory(bom([{'type':'library','name':'old'}]))
        b = m.inventory(bom([comp('new')]))
        rows = m.occurrence_diff(a,b)['changes']
        self.assertEqual([(r['identity'][-1], r['version'],r['before_count'],r['after_count']) for r in rows],
                         [('new','1',0,1),('old',None,1,0)])

    def test_opt_in_cli_changes_status(self):
        a,b = bom([comp()]),bom([comp(),comp()])
        self.assertEqual(self.run_pair(a,b,'--format','json').returncode,0)
        r=self.run_pair(a,b,'--format','json','--occurrences')
        self.assertEqual(r.returncode,1)
        self.assertEqual(json.loads(r.stdout)['occurrences']['count'],1)

    def test_summary_omits_identifiers_in_both_formats(self):
        a,b = bom([comp('secret-internal-name','secret-version')]),bom([comp('secret-internal-name','secret-version')]*2)
        for fmt in ('text','json'):
            r=self.run_pair(a,b,'--summary-only','--occurrences','--format',fmt)
            self.assertEqual(r.returncode,1)
            for value in ('secret-internal-name','secret-version','private-baseline.json','private-release.json'):
                self.assertNotIn(value,r.stdout+r.stderr)
        obj=json.loads(self.run_pair(a,b,'--summary-only','--occurrences','--format','json').stdout)
        self.assertEqual(obj['occurrences'],{'count':1})
        self.assertEqual(obj['duplicate_groups'],{'before':0,'after':1})
        self.assertNotIn('changes',obj)

    def test_summary_dependency_combination(self):
        a=json.loads((ROOT/'examples/graph-before.json').read_text())
        b=json.loads((ROOT/'examples/graph-after.json').read_text())
        r=self.run_pair(a,b,'--summary-only','--dependencies','--occurrences','--format','json')
        obj=json.loads(r.stdout)
        self.assertEqual(r.returncode,1)
        self.assertEqual(obj['dependencies'],{'counts':{'added':0,'removed':1}})
        self.assertEqual(obj['occurrences'],{'count':0})
        self.assertNotIn('adapter',r.stdout)

    def test_invalid_remains_incomplete(self):
        r=self.run_pair({},bom([]),'--summary-only','--occurrences','--format','json')
        self.assertEqual(r.returncode,2)
        self.assertEqual(json.loads(r.stdout)['status'],'incomplete')

    def test_summary_match(self):
        a=bom([comp()])
        r=self.run_pair(a,a,'--summary-only','--format','json')
        self.assertEqual(r.returncode,0)
        self.assertEqual(json.loads(r.stdout)['status'],'match')

if __name__=='__main__':
    unittest.main()
