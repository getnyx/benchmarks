import sys
import tempfile
import unittest
from pathlib import Path

from nyxbench.runner import _maxrss_bytes, execute


class RunnerTest(unittest.TestCase):
    def run_py(self, code, timeout=10, env=None):
        d = Path(tempfile.mkdtemp())
        return execute([sys.executable, "-I", "-c", code], cwd=str(d), env=env or {}, timeout_s=timeout,
                       stdout_path=d / "o", stderr_path=d / "e"), d

    def test_maxrss_units(self):
        self.assertEqual(_maxrss_bytes(237_142_016, "darwin"), 237_142_016)
        self.assertEqual(_maxrss_bytes(231_584, "linux"), 237_142_016)

    def test_ok(self):
        r, d = self.run_py("print('hi')")
        self.assertEqual(r.status, "ok")
        self.assertEqual(r.exit_code, 0)
        self.assertEqual((d / "o").read_text().strip(), "hi")
        self.assertGreater(r.wall_seconds, 0)

    def test_nonzero_exit_is_reported(self):
        r, _ = self.run_py("import sys; sys.exit(3)")
        self.assertEqual(r.exit_code, 3)

    def test_timeout_kills_process_group(self):
        r, _ = self.run_py("import subprocess,sys,time; subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); time.sleep(60)", timeout=1)
        self.assertEqual(r.status, "timeout")
        self.assertLess(r.wall_seconds, 15)

    def test_missing_binary(self):
        d = Path(tempfile.mkdtemp())
        r = execute(["/nonexistent/scanner"], cwd=str(d), env={}, timeout_s=5, stdout_path=d / "o", stderr_path=d / "e")
        self.assertEqual(r.status, "failed")

    def test_tokens_are_not_inherited(self):
        import os
        os.environ["GITHUB_TOKEN"] = "secret-value"
        try:
            r, d = self.run_py("import os; print(os.environ.get('GITHUB_TOKEN', 'absent'))")
        finally:
            del os.environ["GITHUB_TOKEN"]
        self.assertEqual((d / "o").read_text().strip(), "absent")


if __name__ == "__main__":
    unittest.main()
