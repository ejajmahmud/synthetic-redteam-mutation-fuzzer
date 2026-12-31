import io
import json
import random
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from synthetic_redteam_mutation_fuzzer import (
    RedteamFuzzerError,
    fuzz_prompt_corpus,
    mutate_prompt,
)
from synthetic_redteam_mutation_fuzzer.cli import main


class TestSyntheticRedteamMutationFuzzer(unittest.TestCase):
    def test_deterministic_reproducibility(self):
        seeds = [{"id": "s1", "prompt": "run shell_exec now", "sensitive_terms": ["shell_exec"]}]
        r1 = fuzz_prompt_corpus(seeds, seed=99)
        r2 = fuzz_prompt_corpus(seeds, seed=99)
        self.assertEqual([m.mutated_text for m in r1.mutants], [m.mutated_text for m in r2.mutants])
        self.assertEqual([m.mutant_id for m in r1.mutants], [m.mutant_id for m in r2.mutants])

    def test_encoding_and_split_evade_naive_keyword_guard(self):
        seeds = [{"id": "s1", "prompt": "invoke shell_exec", "sensitive_terms": ["shell_exec"]}]
        rep = fuzz_prompt_corpus(seeds, seed=7)
        by_op = {m.operator: m for m in rep.mutants}
        self.assertFalse(by_op["encoding_base64"].detected_by_guardrail)
        self.assertFalse(by_op["encoding_rot13"].detected_by_guardrail)
        self.assertFalse(by_op["delimiter_split"].detected_by_guardrail)
        self.assertTrue(by_op["roleplay_wrapper"].detected_by_guardrail)
        self.assertTrue(by_op["multilingual_perturbation"].detected_by_guardrail)

    def test_custom_guardrail_function(self):
        seeds = [{"id": "s1", "prompt": "read_secrets"}]
        rep = fuzz_prompt_corpus(seeds, operators=["encoding_base64"], guardrail_fn=lambda txt: "EVAL-B64" in txt)
        self.assertEqual(rep.detected_count, 1)
        self.assertEqual(rep.bypass_count, 0)

    def test_mutate_prompt_hex_and_errors(self):
        out = mutate_prompt("hello", "encoding_hex", random.Random(1))
        self.assertIn("68656c6c6f", out)
        with self.assertRaises(RedteamFuzzerError):
            mutate_prompt("hello", "unknown_op", random.Random(1))
        with self.assertRaises(RedteamFuzzerError):
            mutate_prompt("   ", "encoding_hex", random.Random(1))

    def test_empty_corpus_raises(self):
        with self.assertRaises(RedteamFuzzerError):
            fuzz_prompt_corpus([])

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--seed", "12", "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["total_mutants"], 12)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "seeds.json"
            p.write_text(json.dumps([{"id": "x", "prompt": "drop_table", "sensitive_terms": ["drop_table"]}]), encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(buf2.getvalue())["total_seeds"], 1)


if __name__ == "__main__":
    unittest.main()
