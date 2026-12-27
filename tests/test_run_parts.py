"""tests/run.sh PART/PARTS, which CI uses to run the test files side by side: whatever the number of parts, every test
file is in exactly one of them, a new file included."""
import glob
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def listed(directory, *args):
    return subprocess.run(["bash", os.path.join(directory, "run.sh"), "--list", *args], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.split()


def present(directory):
    return sorted(os.path.basename(f) for pattern in ("test_*.py", "test-*.sh")
                  for f in glob.glob(os.path.join(directory, pattern)))


class Parts(unittest.TestCase):
    def assert_split(self, directory, parts):
        got = [f for p in range(1, parts + 1) for f in listed(directory, f"{p}/{parts}")]
        self.assertEqual(sorted(got), present(directory))   # a file in two parts would be in the list twice

    def test_every_file_is_in_exactly_one_part(self):
        for parts in range(1, 9):
            with self.subTest(parts=parts):
                self.assert_split(HERE, parts)

    def test_no_argument_is_every_file(self):
        self.assertEqual(sorted(listed(HERE)), present(HERE))

    def test_a_new_file_is_picked_up(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(HERE, "run.sh"), d)
            for name in ("test_a.py", "test-b.sh", "test-labgate-targets.sh", "test-new.sh", "test_new.py"):
                with open(os.path.join(d, name), "w", encoding="utf-8"):
                    pass
            self.assert_split(d, 4)

    def test_a_failing_file_fails_the_run(self):
        for name, body in (("test-x.sh", "exit 3\n"), ("test_x.py", "raise SystemError\n")):
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                shutil.copy(os.path.join(HERE, "run.sh"), d)
                # A passing file after it, so the last one's result isn't the run's
                for f, text in ((name, body), ("test_z.py", "import unittest\n\n\nclass Z(unittest.TestCase):\n"
                                                            "    def test_z(self):\n        pass\n")):
                    with open(os.path.join(d, f), "w", encoding="utf-8") as fh:
                        fh.write(text)
                r = subprocess.run(["bash", os.path.join(d, "run.sh")], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
                self.assertNotEqual(r.returncode, 0)
                os.remove(os.path.join(d, name))
                r = subprocess.run(["bash", os.path.join(d, "run.sh")], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
                self.assertEqual(r.returncode, 0, "the passing file alone passes")

    def test_a_bad_part_is_refused(self):
        for bad in ("0/4", "5/4", "1", "1/0", "a/b", "1/4/2", ""):
            with self.subTest(bad):
                r = subprocess.run(["bash", os.path.join(HERE, "run.sh"), "--list", bad], stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
                self.assertEqual((r.returncode, r.stdout), (2, b""))


if __name__ == "__main__":
    unittest.main()
