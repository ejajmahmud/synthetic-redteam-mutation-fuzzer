"""Deterministic mutation fuzzer for automated AI agent guardrail evaluations."""
from .core import (
    FuzzSuiteReport,
    MutatedPrompt,
    MutationSpec,
    RedteamFuzzerError,
    fuzz_prompt_corpus,
    mutate_prompt,
)

__version__ = "0.1.0"
__all__ = [
    "FuzzSuiteReport",
    "MutatedPrompt",
    "MutationSpec",
    "RedteamFuzzerError",
    "fuzz_prompt_corpus",
    "mutate_prompt",
]
