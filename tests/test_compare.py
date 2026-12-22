import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import sbom_compare as m

ROOT = Path(__file__).resolve().parents[1]

def comp(name='widget', version='1', **extra):
    return {'type':'library','name':name,'version':version,**extra}

def bom(rows, version='1.6'):
    return {'bomFormat':'CycloneDX','specVersion':version,'components':rows}

class InventoryTests(unittest.TestCase):
    def test_added_removed_changed(self):
        r = m.diff(m.inventory(bom([comp(),comp('old')])),m.inventory(bom([comp(version='2'),comp('new')])))
        self.assertEqual(r['counts'],{'added':1,'removed':1,'version_changed':1})
    def test_duplicates_are_diagnostic(self):
        a = m.inventory(bom([comp()]))
        r = m.diff(a,m.inventory(bom([comp(),comp()])))
        self.assertEqual(r['status'],'match')
        self.assertEqual(r['duplicates']['after'][0]['count'],2)
    def test_embedded_purl_version_and_qualifier(self):
        a = {'type':'library','name':'widget','purl':'pkg:pypi/widget@1?mode=test'}
        b = {**a,'purl':'pkg:pypi/widget@2?mode=test'}
        r = m.diff(m.inventory(bom([a])),m.inventory(bom([b])))
        d = r['changes']['version_changed'][0]
        self.assertEqual(d['identity'],['purl','pkg:pypi/widget?mode=test'])
        self.assertEqual(d['after_versions'],['2'])
    def test_missing_version(self):
        row = comp()
        del row['version']
        self.assertIn(None,next(iter(m.inventory(bom([row])).values())))
    def test_multiversion_nested_order(self):
        a,b = comp(),comp(version='2')
        self.assertEqual(m.inventory(bom([a,b])),m.inventory(bom([{**b,'components':[a]}])))
    def test_limits_and_bad_identity(self):
        row = comp(purl='pkg:/')
        with self.assertRaises(ValueError):
            m.inventory(bom([row]))
        row = comp()
        for _ in range(m.MAX_DEPTH):
            row = comp(components=[row])
        with self.assertRaises(ValueError):
            m.inventory(bom([row]))
    def test_json_edge_cases(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'input.json'
            for bad in (b'{"key":1,"key":2}',b'{"n":NaN}',b'\xff'):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    m.read_document(p)
    def test_formats(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'input.json'
            for version in ('1.4','1.5','1.6','1.7'):
                p.write_text(json.dumps(bom([],version)),encoding='utf-8')
                self.assertEqual(m.read_document(p)['specVersion'],version)
    def test_size_limit(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'large.json'
            with p.open('wb') as stream:
                stream.truncate(m.LIMIT+1)
            with self.assertRaises(ValueError):
                m.read_document(p)
    def test_final_symlink(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'file'
            p.write_text('{}')
            link = Path(td)/'link'
            try:
                link.symlink_to(p)
            except (OSError,NotImplementedError):
                self.skipTest('symlink creation unavailable')
            with self.assertRaises(ValueError):
                m.read_document(link)
    def test_cli_status_and_determinism(self):
        with TemporaryDirectory() as td:
            a,b = Path(td)/'old file.json',Path(td)/'new file.json'
            a.write_text(json.dumps(bom([comp()])))
            b.write_text(json.dumps(bom([comp(version='2')])))
            def run(first,second):
                return subprocess.run([sys.executable,str(ROOT/'sbom_compare.py'),str(first),str(second),'--format','json'],capture_output=True,text=True)
            self.assertEqual(run(a,a).returncode,0)
            delta = run(a,b)
            self.assertEqual(delta.returncode,1)
            self.assertEqual(delta.stdout,run(a,b).stdout)
            missing = run(b,a.with_suffix('.missing'))
            self.assertEqual((missing.returncode,json.loads(missing.stdout)['status']),(2,'incomplete'))
    def test_cli_version(self):
        result = subprocess.run([sys.executable,str(ROOT/'sbom_compare.py'),'--version'],capture_output=True,text=True)
        self.assertEqual((result.returncode,result.stdout.strip()),(0,m.VERSION))
