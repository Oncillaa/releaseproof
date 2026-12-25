import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from releaseproof.core import report, finding
from releaseproof.html_report import html_text

PROJECT = Path(__file__).resolve().parents[1]


class HtmlTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, '-B', '-m', 'releaseproof', *map(str, args)],
                              cwd=PROJECT, capture_output=True, text=True, check=False)

    def test_manifest_html_cli(self):
        args = ('manifest', 'verify', '--root', 'examples', 'examples/manifest.json')
        check = self.cli(*args, '--format', 'html')
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertIn('Artifact integrity', check.stdout)
        self.assertIn('No findings', check.stdout)
        self.assertIn('Artifacts matched', check.stdout)
        self.assertIn('Content-Security-Policy', check.stdout)
        self.assertEqual(self.cli(*args, '--format', 'json').returncode, check.returncode)

    def test_zip_warning_strict_html_matches_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bundle.zip'
            with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr('sample.txt', b'abc' * 10000)
            args = ('zip', path, '--max-ratio', '10', '--strict')
            html = self.cli(*args, '--format', 'html')
            j = self.cli(*args, '--format', 'json')
            self.assertEqual(html.returncode, j.returncode)
            self.assertEqual(j.returncode, 1)
            self.assertEqual(json.loads(j.stdout)['risk'], 'warn')
            self.assertIn('compression_ratio_limit', html.stdout)
            self.assertIn('sample.txt', html.stdout)

    def test_html_escapes_paths(self):
        result = report('zip', [finding('fail', 'fake_rule', '<script>alert(1)</script>\x01 é')],
                        scanned=True, entries_declared=1, expanded_bytes_declared=1)
        html = html_text(result, 1)
        self.assertNotIn('<script>', html)
        self.assertNotIn('\x01', html)
        self.assertIn('&lt;script&gt;', html)
        self.assertIn('&#233;', html)
        self.assertTrue(html.isascii())


if __name__ == '__main__':
    unittest.main()
