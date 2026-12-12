# FUSE model review benchmark artifacts

- `current.json` is the versioned public benchmark artifact, with validated structured responses and individual run records.
- `snapshots/*.json` preserves prior distinct result sets; the dashboard can select any archived snapshot.
- `current.md` and `analysis-summary.json` are generated from `current.json` by the R analysis.
- `charts/*.svg` are R-generated visualizations. They are checked with the analysis artifact.
- `review-sample.json` is a bounded, deterministic sample: one lowest-index attempt per case/model, with up to one SHA-256-ranked example in each model/category/outcome group. `failure_count` covers the full run population; `failure_sample_count` and `pass_sample_count` describe selected examples. Every selected entry has a recorded human classification. This bounded review does not human-validate the full benchmark or estimate error prevalence.
- `current.checkpoint.jsonl` is local resumable execution state and is not part of the public report set.

Run an explicitly selected installed model campaign with `python scripts/benchmark_reasoning_model.py --model qwen3.5:4b --repetitions 3` or select multiple exact tags with `python scripts/run_reasoning_model_campaign.py`. The tools never pull model weights. Use `--resume` with the same checkpoint to continue an interrupted campaign.

See [the analysis project](../../research/R/model-benchmark/README.md), [the frozen dataset](../../research/model-benchmark/dataset-v1.json), and [the results schema](../../research/model-benchmark/results-v1.schema.json) for definitions and reproduction steps.
