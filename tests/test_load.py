"""The reader: the same data as PyYAML's own, and many times faster."""
import math
import time
import unittest
from pathlib import Path

import yaml

from ghaudit import load as reader

ROOT = Path(__file__).resolve().parents[1]
FILES = sorted([*(ROOT / "examples").glob("*.yml"), *(ROOT / ".github").rglob("*.yml")])
ODD = {
    "empty": "", "only a comment": "# nothing\n", "a list": "- a\n- 1\n", "plain text": "hello",
    "bare on": "on: push\n", "yes and no as keys": "yes: 1\nno: 2\n", "numbers and dates": "a: 0x1F\nb: 1_000\nc: 1.5\nd: 2026-12-23\ne: ~\n",
    "alias": "a: &x {k: [1, 2]}\nb: *x\n", "merge": "base: &b {k: 1, j: 2}\njob:\n  <<: *b\n  k: 3\n",
    "merge of two": "a: &a {x: 1}\nb: &b {x: 2, y: 3}\nc:\n  <<: [*a, *b]\n", "same key twice": "a: 1\na: 2\n",
    "block text": "run: |\n  one\n\n  two\nnext: >\n  three\n  four\n", "quoted number": "a: '1'\nb: \"on\"\n",
    "lone surrogate": 'a: "\\uD800"\n', "text beyond ASCII": "name: Pr\u00fcfung \u2713\n",
}
REFUSED = {"cut short": "a: [1, 2", "tab": "a:\n\t- b\n", "two documents": "a: 1\n---\nb: 2\n", "own type": "a: !!python/name:os.system x\n",
           "list as key": "? [a, b]\n: 1\n"}


class SameData(unittest.TestCase):
    def test_files_of_this_repo(self):
        self.assertGreater(len(FILES), 3)
        for f in FILES:
            raw = f.read_text(encoding="utf-8")
            self.assertEqual(reader.load(raw), yaml.safe_load(raw), f)

    def test_odd_input(self):
        for name, raw in ODD.items():
            with self.subTest(name):
                self.assertEqual(reader.load(raw), yaml.safe_load(raw))

    def test_what_pyyaml_refuses_is_refused(self):
        for name, raw in REFUSED.items():
            with self.subTest(name):
                with self.assertRaises(yaml.YAMLError):
                    yaml.safe_load(raw)
                with self.assertRaises(yaml.YAMLError):
                    reader.load(raw)

    def test_an_alias_to_its_own_parent_ends(self):
        wf = reader.load("a: &a\n  b: *a\n")
        self.assertIs(wf["a"]["b"], wf["a"])

    def test_line_of_a_value(self):
        wf = reader.load("on: push\njobs:\n  j:\n    steps:\n      - run: |\n          one\n          two\n")
        step = wf["jobs"]["j"]["steps"][0]
        self.assertEqual(reader.line_of(wf, "on"), 1)
        self.assertEqual(reader.line_of(step, "run", step["run"].index("two")), 7)
        self.assertEqual(reader.line_of({"plain": "dict"}, "plain"), 1)


@unittest.skipUnless(yaml.__with_libyaml__, "this PyYAML was built without its compiled reader")
class Fast(unittest.TestCase):
    def test_at_least_twice_as_fast_as_the_reader_written_in_python(self):
        """The two readers meet on the same text in the same process, so a slow machine slows both. The compiled one is
        about ten times as fast; under twice means it is no longer in use."""
        raw = [f.read_text(encoding="utf-8") for f in FILES] * 3

        def best(read):
            took = math.inf
            for _ in range(3):
                start = time.perf_counter()
                for text in raw:
                    read(text)
                took = min(took, time.perf_counter() - start)
            return took
        self.assertLess(best(reader.load) * 2, best(yaml.safe_load))


if __name__ == "__main__":
    unittest.main()
