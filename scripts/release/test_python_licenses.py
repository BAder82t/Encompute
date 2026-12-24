"""Tests of the Python license policy (python_licenses.py). No network.

    python3 -m unittest discover -s scripts/release -p 'test_python_licenses.py'
"""

import unittest

from python_licenses import to_spdx, verdict

# The license expression PyPI gives for torch 2.15.0.
TORCH = ("Apache-2.0 AND Apache-2.0 WITH LLVM-exception AND BSD-2-Clause AND "
         "BSD-3-Clause AND BSL-1.0 AND ISC AND MIT AND Zlib")


class Policy(unittest.TestCase):
    def expect(self, want, *exprs):
        for e in exprs:
            with self.subTest(expr=e):
                self.assertEqual(verdict(e)[0], want)

    def test_apache_with_the_llvm_exception_passes(self):
        self.expect("PASS", "Apache-2.0 WITH LLVM-exception", TORCH)

    def test_torch_metadata_passes(self):
        self.assertEqual(to_spdx("torch", {"license_expression": TORCH}),
                         (TORCH, "license_expression"))

    def test_the_exception_is_accepted_on_apache_only(self):
        self.expect("FAIL", "MIT WITH LLVM-exception", "GPL-3.0-only WITH LLVM-exception",
                    "GPL-3.0-or-later WITH GCC-exception-3.1",
                    "Apache-2.0 WITH Other-exception", "LLVM-exception")

    def test_a_copyleft_part_still_fails(self):
        self.expect("FAIL", "GPL-3.0-only", TORCH + " AND GPL-3.0-only",
                    "Apache-2.0 WITH LLVM-exception AND LGPL-2.1-only")

    def test_unknown_fails(self):
        self.expect("FAIL", None, "", "LicenseRef-Proprietary")

    def test_or_and_reviewed(self):
        self.expect("PASS", "GPL-3.0-only OR MIT")
        self.expect("REVIEWED", "MPL-2.0", "MPL-2.0 AND MIT")


if __name__ == "__main__":
    unittest.main()
