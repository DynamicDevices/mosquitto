#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compile the actual broker logging block against controlled TLS fixtures.

Run directly with Python 3 and a C99 compiler. No TLS libraries, network,
certificates or broker credentials are needed. This is a focused logging test,
not a replacement for broker integration tests. Assisted-by: Briar.
"""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parents[1] / "src" / "handle_connect.c"
START = "#ifdef WITH_TLS\n\t\t{\n\t\t\tSSL *tls = context->ssl;"
END = "\n\t\tif(context->is_bridge){"


class TLSNegotiationLog(unittest.TestCase):
    def compile_and_run(self, websockets):
        compiler = shutil.which("cc")
        if compiler is None:
            self.skipTest("A C99 compiler is required")
        source = SOURCE.read_text()
        self.assertEqual(source.count(START), 1)
        start = source.index(START)
        end = source.index(END, start)
        snippet = source[start:end]
        # The production block must remain under the existing logging switch.
        self.assertTrue(source[:start].endswith("if(db.config->connection_messages == true){\n"))
        with tempfile.TemporaryDirectory(prefix="mosquitto-tls-log-") as temporary:
            directory = Path(temporary)
            (directory / "tls-log.inc").write_text(snippet)
            shutil.copyfile(HERE / "tls_negotiation_log.c", directory / "fixture.c")
            flags = ["-DWITH_TLS"]
            if websockets:
                flags.append("-DWITH_WEBSOCKETS")
            compiled = subprocess.run(
                [compiler, "-std=c99", "-Wall", "-Wextra", "-Werror", *flags,
                 str(directory / "fixture.c"), "-o", str(directory / "fixture")],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(directory / "fixture")],
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("PASS:", result.stdout)

    def test_native(self):
        self.compile_and_run(False)

    def test_websockets_with_both_ssl_pointer_forms(self):
        self.compile_and_run(True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
