import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import sbom_compare as a

DOC = '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
def changed(info, key):
    keys = ('st_mode', 'st_file_attributes', 'st_size', 'st_dev', 'st_ino', 'st_mtime_ns', 'st_ctime_ns')
    data = {k: getattr(info, k, 0) for k in keys}
    data[key] += 1
    return SimpleNamespace(**data)

class InputConsistency(unittest.TestCase):
    def test_plain_file(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'input.json'
            p.write_text(DOC, encoding='utf-8')
            self.assertEqual(a.read_document(p), json.loads(DOC))

    def test_changed_before_open(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'input.json'
            p.write_text(DOC, encoding='utf-8')
            for key in (('st_size',) if a.os.name == 'nt' else ('st_size', 'st_mtime_ns', 'st_ctime_ns')):
                with self.subTest(key=key), patch.object(a.os, 'fstat', return_value=changed(p.stat(), key)):
                    with self.assertRaises(ValueError):
                        a.read_document(p)

    def test_changed_during_read(self):
        with TemporaryDirectory() as td:
            p = Path(td)/'input.json'
            p.write_text(DOC, encoding='utf-8')
            info = p.stat()
            with patch.object(a.os, 'fstat', side_effect=[info, changed(info, 'st_ctime_ns')]):
                with self.assertRaises(ValueError):
                    a.read_document(p)

    def test_parent_symlink_cli_fails_closed(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            real = root/'actual'
            real.mkdir()
            p = real/'input.json'
            p.write_text(DOC, encoding='utf-8')
            link = root/'link'
            try:
                link.symlink_to(real, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest('symlink privilege unavailable')
            result = subprocess.run([sys.executable, str(Path(a.__file__).resolve()), str(link/'input.json'), str(p), '--format','json'], text=True, capture_output=True)
            self.assertEqual(2, result.returncode)
            self.assertEqual('incomplete', json.loads(result.stdout)['status'])
            self.assertNotIn(td, result.stdout + result.stderr)
