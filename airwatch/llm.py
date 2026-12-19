"""Optional local language-model backend for the Air Watch controller.

This runs a very small GGUF language model fully offline through
``llama-cpp-python``. The model is not asked to write text for the user. It
only chooses one control action word for the app from a fixed list. If the
package or the model file is missing, Air Watch keeps running with its
rule-based controller.
"""

from __future__ import annotations

import logging
import os

from .config import AIConfig

LOG = logging.getLogger("airwatch.llm")

# Grammar forces the model to answer with exactly one action word.
ACTION_GRAMMAR = r'''root ::= "STEADY" | "SWEEP" | "FOCUS" | "HUNT"'''


class LanguageModelError(RuntimeError):
    pass


class LlamaCppLanguageModel:
    """Small wrapper around a local GGUF model loaded with llama-cpp-python."""

    def __init__(
        self,
        model_path: str,
        *,
        context_size: int = 512,
        threads: int = 2,
        max_tokens: int = 8,
        verbose: bool = False,
    ) -> None:
        if not model_path or not os.path.isfile(model_path):
            raise LanguageModelError(
                "LLM model file not found: %s" % (model_path or "(empty)")
            )
        self.model_path = model_path
        self.max_tokens = max(1, int(max_tokens))
        try:
            from llama_cpp import Llama  # type: ignore
        except Exception as exc:
            raise LanguageModelError(
                "llama-cpp-python is not installed. Install it with: "
                "pip install llama-cpp-python"
            ) from exc
        try:
            self._llm = Llama(
                model_path=model_path,
                n_ctx=max(128, int(context_size)),
                n_threads=max(1, int(threads)),
                verbose=verbose,
                logits_all=False,
            )
        except Exception as exc:
            raise LanguageModelError("Could not load LLM model: %s" % exc) from exc
        self._grammar = None
        try:
            from llama_cpp import LlamaGrammar  # type: ignore

            self._grammar = LlamaGrammar.from_string(ACTION_GRAMMAR, verbose=False)
        except Exception as exc:
            LOG.debug("LLM grammar is not available: %s", exc)

    def generate(self, prompt: str, max_tokens: int | None = None) -> str:
        """Return model text for a prompt. Only one short action word is wanted."""
        tokens = self.max_tokens if max_tokens is None else max(1, int(max_tokens))
        kwargs = {
            "max_tokens": tokens,
            # A little sampling lets the tiny model propose different actions;
            # the Q-learning table picks the best one over time.
            "temperature": 0.3 if self._grammar is not None else 0.0,
            "top_p": 1.0,
            "stop": ["\n", "\r", ".", ","],
            "echo": False,
        }
        result = None
        if self._grammar is not None:
            try:
                result = self._llm.create_completion(
                    prompt, grammar=self._grammar, **kwargs
                )
            except Exception as exc:
                LOG.debug("LLM grammar call failed; retrying without grammar: %s", exc)
                result = None
        if result is None:
            result = self._llm.create_completion(prompt, **kwargs)
        if isinstance(result, dict):
            choices = result.get("choices") or []
            if choices:
                return str(choices[0].get("text") or "")
        return ""


def load_language_model(cfg: AIConfig) -> tuple[LlamaCppLanguageModel | None, str | None]:
    """Load the configured local model. Returns (model, error_text)."""
    if not cfg.model_path:
        return None, "ai.model_path is empty"
    if not os.path.isfile(cfg.model_path):
        return None, "LLM model file not found: %s" % cfg.model_path
    try:
        model = LlamaCppLanguageModel(
            cfg.model_path,
            context_size=cfg.model_context,
            threads=cfg.model_threads,
            max_tokens=cfg.model_max_tokens,
        )
    except LanguageModelError as exc:
        return None, str(exc)
    LOG.info("Loaded local LLM: %s", cfg.model_path)
    return model, None
