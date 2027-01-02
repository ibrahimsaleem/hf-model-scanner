# hf-model-scanner

[![ci](https://github.com/ibrahimsaleem/hf-model-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/ibrahimsaleem/hf-model-scanner/actions/workflows/ci.yml)

**Scan the model before you load it.** A static scanner for Hugging Face model repos. It reads pickle opcodes without unpickling, checks safetensors headers, and flags repo files and configs that turn "download a model" into "run someone's code". Pure Python standard library, no API keys, and it never executes anything it scans.

<img src="docs/diagram.png" alt="How the scanner reads a model repo without loading it" width="600">

## Problem
`torch.load` on a `.bin` or `.pt` file runs whatever the pickle says. A model repo can also ship `auto_map` + `trust_remote_code` python, executables, or a Jinja `chat_template` written to escape its sandbox. Most people find out after loading.

## What it checks
| Area | Checks |
|---|---|
| Pickle (`.bin .pt .pth .pkl .ckpt`, incl. torch zip archives) | Every imported global via `GLOBAL` / `STACK_GLOBAL` / `INST`. Dangerous modules (os, subprocess, socket, builtins.eval...) are critical. Anything off an allowlist of tensor-loading globals is high. Malformed streams are medium. |
| safetensors | Header length and JSON validity, tensor offsets inside the data region, shape x dtype matches span size, overlapping tensors |
| Repo files | Shipped executables and scripts (`.exe .sh .dll .so ...`), `.py` files, pickle-only weights with no safetensors alternative |
| `config.json` | `trust_remote_code`, `auto_map` custom code |
| `tokenizer_config.json` | `chat_template` containing Jinja sandbox-escape patterns |

Output: `reports/<name>.json` + `.html`, a verdict (`DANGEROUS`, `SUSPICIOUS`, `REVIEW`, `NO FINDINGS`) and a 0-100 risk score.

## Run it
```
uv venv && uv pip install -e ".[dev]"
.venv/bin/hf-model-scanner hf:prajjwal1/bert-tiny          # fetch + scan a public repo
.venv/bin/hf-model-scanner ./some/model/dir --fail-on high   # exit 1 for CI gates
.venv/bin/pytest -q
```

## Measured results
**Test fixtures** (generated in the tests; the "malicious" pickle is built from `os.system` but is never run):

| Fixture | Result |
|---|---|
| benign safetensors + config | NO FINDINGS, score 0 |
| pickle importing `os.system` (raw and inside a torch-style zip) | DANGEROUS, `pickle-dangerous-global` |
| same pickle, with a sentinel file as the payload | sentinel **not** created: the scanner never executes it |
| plain `OrderedDict` pickle | not flagged dangerous; `pickle-only` medium |
| truncated / out-of-range / overlapping / mis-sized safetensors | each caught with its own code |
| `trust_remote_code`, `auto_map`, `.sh`, `.py`, Jinja gadget | each caught |

9 tests, all passing.

**Three real public repos** (scanned 24 Dec 2026, reports in [`reports/`](reports)):

| Repo | Files | Verdict | Score | Findings |
|---|---|---|---|---|
| hf-internal-testing/tiny-random-bert | 10 | NO FINDINGS | 0 | pickle format note only |
| prajjwal1/bert-tiny | 5 | REVIEW | 15 | weights are pickle-only |
| sshleifer/tiny-gpt2 | 9 | REVIEW | 15 | weights are pickle-only |

None of the three contained a dangerous import. That is the expected result for these tiny, widely used repos, and it is the only claim here: no malicious public model was found or used.

## Limits (read these)
- Allowlist heuristic. A novel but legitimate global is reported as `high` (false positive); a clever gadget built from an allowlisted global would be missed.
- Does not cover Keras/H5 Lambda layers, GGUF, ONNX, or `.npy` object arrays.
- Not a replacement for dedicated scanners such as picklescan or ModelScan; it is a small, readable reference implementation.
- Gated and private repos are not supported.

MIT licensed.
