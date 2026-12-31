import json, subprocess, sys, tempfile, unittest
from pathlib import Path
import sbom_compare as a
def row(t,**fields): return dict(name="sensitive-demo",type=t,purl="pkg:pypi/sensitive-demo@1",**fields)
def doc(*rows): return dict(bomFormat="CycloneDX",specVersion="1.6",components=list(rows))
class ComponentTypes(unittest.TestCase):
    def test_type_change_and_nested_order(self):
        left=doc(row("library"),row("library"));right=doc(row("library"),row("application"))
        old,new=map(a.component_type_inventory,(left,right))
        result=a.component_type_diff(old,new)
        self.assertEqual(1,result["count"]);self.assertEqual({"library":2},result["changes"][0]["before_types"])
        self.assertEqual({"application":1,"library":1},result["changes"][0]["after_types"])
        self.assertEqual(0,a.component_type_diff(new,a.component_type_inventory(doc(*reversed(right["components"]))))["count"])
    def test_coordinate_type_change_not_shared(self):
        old=doc(dict(name="demo",type="library",version="1"));new=doc(dict(name="demo",type="application",version="1"))
        self.assertEqual(0,a.component_type_diff(a.component_type_inventory(old),a.component_type_inventory(new))["shared_pairs"])
    def test_nested_occurrences(self):
        x=row("library",components=[row("application")])
        self.assertEqual({"library":1,"application":1},dict(next(iter(a.component_type_inventory(doc(x)).values()))))
    def test_cli_default_opt_in_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths=[Path(tmp)/"before.json",Path(tmp)/"after.json"]
            for path,content in zip(paths,[doc(row("library")),doc(row("application"))]):path.write_text(json.dumps(content))
            def run(*flags):
                return subprocess.run([sys.executable,a.__file__,*map(str,paths),*flags],capture_output=True,text=True)
            self.assertEqual(0,run("--format","json").returncode)
            result=run("--format","json","--component-types","--summary-only")
            self.assertEqual(1,result.returncode);self.assertNotIn("sensitive-demo",result.stdout)
            self.assertEqual({"count":1,"shared_pairs":1},json.loads(result.stdout)["component_types"])
            self.assertIn("component type changed:",run("--component-types").stdout)
            self.assertIn("component type changes: 1/1",run("--component-types","--summary-only").stdout)
