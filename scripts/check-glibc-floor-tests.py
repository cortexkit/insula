#!/usr/bin/env python3
"""Exercise the Linux release check with readelf version-info fixtures."""

import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch


CHECKER = Path(__file__).with_name("check-glibc-floor.py")
BINARY = "ck-insula"
READELF = ["readelf", "--wide", "--version-info", "--", BINARY]


class GlibcFloorTests(unittest.TestCase):
    def run_checker(self, output=None, failure=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", [str(CHECKER), BINARY]),
            patch.object(subprocess, "check_output", return_value=output, side_effect=failure) as readelf,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as exit_status,
        ):
            runpy.run_path(str(CHECKER), run_name="__main__")
        self.assertEqual(readelf.call_args.args, (READELF,))
        return exit_status.exception.code, stdout.getvalue(), stderr.getvalue()

    def test_accepts_2_28_and_ignores_definitions(self):
        result = self.run_checker("""
Version definition section '.gnu.version_d' contains 1 entry:
  0x0010: Rev: 1  Flags: none  Index: 2  Cnt: 1  Name: GLIBC_2.99

Version needs section '.gnu.version_r' contains 1 entry:
  000000: Version: 1  File: libc.so.6  Cnt: 2
  0x0010:   Name: GLIBC_2.28  Flags: none  Version: 3
  0x0020:   Name: GLIBC_2.9  Flags: none  Version: 2
""")
        self.assertEqual(result, (0, "ck-insula: requires GLIBC_2.28 (limit GLIBC_2.28)\n", ""))

    def test_rejects_2_29(self):
        self.assert_rejects_2_29("none")

    def test_rejects_weak_2_29(self):
        self.assert_rejects_2_29("WEAK")

    def assert_rejects_2_29(self, flags):
        result = self.run_checker(f"""
Version needs section '.gnu.version_r' contains 1 entry:
  000000: Version: 1  File: libc.so.6  Cnt: 2
  0x0010:   Name: GLIBC_2.29  Flags: {flags}  Version: 3
  0x0020:   Name: GLIBC_2.28  Flags: none  Version: 2
""")
        self.assertEqual(result, (1, "", "ck-insula: requires GLIBC_2.29 (limit GLIBC_2.28)\n"))

    def test_readelf_failure_refuses_even_acceptable_output(self):
        partial_output = "  0x0010: Name: GLIBC_2.28 Flags: none Version: 2\n"
        failure = subprocess.CalledProcessError(1, READELF, output=partial_output)
        code, stdout, stderr = self.run_checker(failure=failure)
        self.assertEqual((code, stdout), (2, ""))
        self.assertIn("readelf failed", stderr)

    def test_no_glibc_requirements_refuses_to_report_a_floor(self):
        result = self.run_checker("No version information found in this file.\n")
        self.assertEqual(result, (2, "", "ck-insula: no glibc version requirements found\n"))


if __name__ == "__main__":
    unittest.main()
