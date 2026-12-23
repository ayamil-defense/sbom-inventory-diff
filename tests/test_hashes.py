"""Synthetic local hash-evidence comparison tests."""
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import sbom_compare as m
from test_compare import bom, comp, ROOT

def digest(char='a', alg='SHA-256', length=64):
    return {'alg': alg, 'content': char * length}

def compare(old, new):
    return m.hash_diff(m.hash_inventory(old), m.hash_inventory(new))

class HashTests(unittest.TestCase):
    def run_pair(self, old, new, *flags):
        with TemporaryDirectory() as tmp:
            a,b = Path(tmp)/'private-baseline.json',Path(tmp)/'private-release.json'
            a.write_text(json.dumps(old), encoding='utf-8')
            b.write_text(json.dumps(new), encoding='utf-8')
            return subprocess.run([sys.executable, str(ROOT/'sbom_compare.py'),
                                   str(a), str(b), *flags], capture_output=True, text=True)

    def test_same_version_changed_digest_opt_in(self):
        old=bom([comp(hashes=[digest()])]); new=bom([comp(hashes=[digest('b')])])
        base=self.run_pair(old,new,'--format','json')
        self.assertEqual(base.returncode,0)
        self.assertNotIn('hashes',json.loads(base.stdout))
        r=self.run_pair(old,new,'--format','json','--hashes')
        self.assertEqual(r.returncode,1)
        obj=json.loads(r.stdout)
        self.assertEqual(obj['counts'],{'added':0,'removed':0,'version_changed':0})
        self.assertEqual(obj['hashes']['count'],1)
        self.assertEqual(obj['hashes']['covered_pairs'],1)
        self.assertEqual(obj['hashes']['changes'][0]['before_variants'],
                         [{'hashes':[digest()],'count':1}])

    def test_normalize_case_order_and_duplicate_entries(self):
        hashes=[digest(), digest('b','SHA-512',128)]
        old=bom([comp(hashes=hashes)])
        new=bom([comp(hashes=[digest('B','SHA-512',128),digest('A'),digest('A')])])
        self.assertEqual(compare(old,new),{'count':0,'shared_pairs':1,'covered_pairs':1,'changes':[]})

    def test_absence_is_empty_but_loss_is_detected(self):
        a,b,c=bom([comp()]),bom([comp(hashes=[])]),bom([comp(hashes=[digest()])])
        self.assertEqual(compare(a,b),{'count':0,'shared_pairs':1,'covered_pairs':0,'changes':[]})
        r=compare(c,a)
        self.assertEqual(r['count'],1)
        self.assertEqual(r['changes'][0]['after_variants'],[{'hashes':[],'count':1}])
        self.assertEqual(compare(a,c)['count'],1)

    def test_nested_and_changed_version_scope(self):
        old=bom([comp('parent',components=[comp(hashes=[digest()]),comp('upgrade','1',hashes=[digest()])])])
        new=bom([comp('parent',components=[comp(hashes=[digest('b')]),comp('upgrade','2',hashes=[digest('b')])])])
        r=compare(old,new)
        self.assertEqual((r['shared_pairs'],r['covered_pairs'],r['count']),(2,1,1))
        self.assertEqual(r['changes'][0]['identity'][-1],'widget')

    def test_different_occurrence_assignment_detected_and_deterministic(self):
        a,b=digest(),digest('b','SHA-512',128)
        old=bom([comp(hashes=[a,b]),comp()])
        new=bom([comp(hashes=[a]),comp(hashes=[b])])
        r=compare(old,new)
        self.assertEqual(r['count'],1)
        self.assertEqual(len(r['changes'][0]['before_variants']),2)
        self.assertEqual(compare(old,new),compare(bom(old['components'][::-1]),bom(new['components'][::-1])))
        # Same union of digests and same number of hashed occurrences can still differ.
        x=bom([comp(hashes=[a]),comp(hashes=[a,b])])
        y=bom([comp(hashes=[b]),comp(hashes=[a,b])])
        self.assertEqual(compare(x,y)['count'],1)

    def test_missing_version_and_package_url(self):
        shared={'type':'library','name':'widget','purl':'pkg:generic/widget'}
        a=bom([{**shared,'hashes':[digest()]}])
        b=bom([{**shared,'hashes':[digest('b')]}])
        self.assertEqual(compare(a,b)['changes'][0]['version'],None)
        self.assertEqual(compare(a,b)['changes'][0]['identity'],['purl','pkg:generic/widget'])

    def test_invalid_hash_rows_fail_closed_only_when_selected(self):
        good=bom([comp()])
        for bad in (None, {}, [None], [{'alg':['SHA-256'],'content':'a'*64}],
                    [digest('g')], [digest(length=40)], [digest(alg='sha256')],
                    [{**digest(),'extra':1}], [{'alg':'SHA-256','content':False}],
                    [digest(alg='Streebog-256')]):
            with self.subTest(bad=bad):
                doc=bom([comp('removed',hashes=bad)])
                self.assertEqual(self.run_pair(doc,good).returncode,1)
                check=self.run_pair(doc,good,'--hashes','--format','json')
                self.assertEqual(check.returncode,2)
                self.assertEqual(json.loads(check.stdout)['status'],'incomplete')
                self.assertNotIn('removed',check.stdout)

    def test_supported_algorithms_and_spec_versions(self):
        for version in ('1.4','1.5','1.6','1.7'):
            doc=bom([comp(hashes=[digest(alg='BLAKE3',length=96),digest(alg='SHA3-384',length=96)])],version)
            self.assertEqual(compare(doc,doc)['covered_pairs'],1)
        doc=bom([comp(hashes=[digest(alg='Streebog-512',length=128)])],'1.7')
        self.assertEqual(compare(doc,doc)['covered_pairs'],1)

    def test_hash_limit_across_nested_rows(self):
        doc=bom([comp(hashes=[digest()],components=[comp('child',hashes=[digest()])])])
        with patch.object(m,'MAX_HASHES',1):
            with self.assertRaises(ValueError):
                m.hash_inventory(doc)

    def test_summary_privacy_and_combined_flags(self):
        old=bom([comp('private-widget','private-version',**{'bom-ref':'one'},hashes=[digest()])])
        new=bom([comp('private-widget','private-version',**{'bom-ref':'two'},hashes=[digest('b')])])
        old['dependencies']=[{'ref':'one','dependsOn':[]}]
        new['dependencies']=[{'ref':'two','dependsOn':[]}]
        for fmt in ('json','text'):
            r=self.run_pair(old,new,'--hashes','--summary-only','--occurrences','--dependencies','--format',fmt)
            self.assertEqual(r.returncode,1)
            for secret in ('private-widget','private-version','private-baseline','private-release',
                           'a'*64,'b'*64,'SHA-256'):
                self.assertNotIn(secret,r.stdout+r.stderr)
            if fmt=='json':
                obj=json.loads(r.stdout)
                self.assertEqual(obj['hashes'],{'count':1,'shared_pairs':1,'covered_pairs':1})
                self.assertEqual(obj['dependencies']['counts'],{'added':0,'removed':0})
                self.assertEqual(obj['occurrences']['count'],0)

    def test_metadata_and_external_reference_hashes_not_compared(self):
        row=comp(externalReferences=[{'type':'distribution','url':'https://example.invalid/synthetic',
                                     'hashes':[digest()]}])
        doc=bom([row])
        doc['metadata']={'component':comp('app',hashes=[digest()])}
        other=bom([comp()])
        self.assertEqual(compare(doc,other)['covered_pairs'],0)

if __name__=='__main__':
    unittest.main()
