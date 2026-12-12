"""Run several explicitly selected, locally installed Ollama models on one frozen dataset."""

from __future__ import annotations

from benchmark_reasoning_model import main


if __name__ == "__main__":
    raise SystemExit(main(multi_model=True))
