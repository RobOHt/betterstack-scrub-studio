"""The files in this repo fit together. Run with python3 -m unittest discover tests."""
import difflib
import hashlib
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).parent.parent
OFFICIAL = ROOT / "fixtures" / "scrub-errors-cc2c08f7474a.py"
PATCHED = ROOT / "python" / "scrub_errors_patched.py"


def program(script):
    return subprocess.run([sys.executable, script], input=(ROOT / "fixtures" / "default.vrl").read_text(), capture_output=True, text=True, check=True).stdout


class Files(unittest.TestCase):
    def test_official_script_has_the_checksum_from_the_guide(self):
        self.assertEqual(hashlib.sha256(OFFICIAL.read_bytes()).hexdigest(), "cc2c08f7474a66b55ab10bd196ffd88f90815ecb1580bed6891560a1c18f2f0c")

    def test_programs_come_from_the_scripts(self):
        self.assertEqual(program(OFFICIAL), (ROOT / "programs" / "today.vrl").read_text())
        self.assertEqual(program(PATCHED), (ROOT / "programs" / "patched.vrl").read_text())

    def test_diff_is_the_difference(self):
        old, new = (p.read_text().splitlines(keepends=True) for p in (OFFICIAL, PATCHED))
        self.assertEqual("".join(difflib.unified_diff(old, new, "scrub-errors.py", "scrub-errors.py")), (ROOT / "python" / "scrub-errors.diff").read_text())


if __name__ == "__main__":
    unittest.main()
