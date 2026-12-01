# mcp-permbridge

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24704181.svg)](https://doi.org/10.5281/zenodo.24704181)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Research artifact and reference implementation for:

> **Cross-Layer Compilation of MCP Tool Permission Declarations and the Enforceability Gap**  
> Minghui Liu · Independent Researcher · ORCID: [0009-0002-9200-4852](https://orcid.org/0009-0002-9200-4852)  
> **Technical Report / Preprint (Zenodo):** [https://doi.org/10.5281/zenodo.24704181](https://doi.org/10.5281/zenodo.24704181) ([record page](https://zenodo.org/records/24704181); all versions DOI: [`10.5281/zenodo.24704180`](https://doi.org/10.5281/zenodo.24704180))

> **Disambiguation:** This project (`permbridge`, a Python/Linux cross-layer MCP permission compiler, stdio protocol gateway, and Landlock/seccomp/`srt` sandbox wrapper) is independent of and unrelated to the open-source Rust static configuration comparator `julianlopezfp/permbridge`.

---

## Overview

The Model Context Protocol (MCP) provides no built-in way for servers to declare required permissions, and local stdio servers execute as ordinary user processes outside the model's or client's visibility. This artifact implements **deterministic, out-of-model permission enforcement** and **layer-by-layer enforceability reporting**:

1. **Comparable Permission Manifests (Chapter 4, Appendix A–B):** Extends the AgentBound capability vocabulary with structured scopes across **7 categories and 20 actions** (`permbridge-manifest-0.1.schema.json`), supporting decidable scope containment (`scope.py`), monotonic L1–L4 risk grading with lethal-trifecta combination alerts (`grading.py`), and manifest version diffing.
2. **Cross-Layer Compilation & Enforceability Matrix (Chapter 5):** Compiles a single manifest into three layers — a **stdio protocol gateway** (`gateway.py`), an **OS sandbox** (`pb_landlock.py`: Linux Landlock + seccomp, plus optional outer `@anthropic-ai/sandbox-runtime` / `srt` egress proxy via `pb_srt_runner.mjs`), and **client configuration snippets** (`codex`, `claude_code`, `antigravity`) — reporting exact / relaxed / tightened / unenforceable status cell by cell (`report.py`). Across the 20 scope forms, 12 are exact under at least one backend configuration and 8 under none, exposing **tool-vs-process granularity mismatch** and **within-process backend conflicts**.
3. **Evaluation Suite & Raw Results (Chapter 6):** Reproducible Linux VM benchmark suite (`eval_suite/`) covering synthetic over-privilege/injection cases (**M1–M10**), adapted **DVMS (C1–C10)** and **MCP-Artifact RQ3 (Tasks 1–3)** benchmarks, **22 benign tasks** across 4 servers (`filesystem`, `git`, `fetch`, `weather`), and raw JSON outputs (`eval_suite/results/`).

### Headline Results (Linux VM)

- **Security (M1–M8):** Among five configurations (`none`, `gateway-only`, `sandbox-only`, `srt-only`, `full`), only `full` blocked or detected all 8 classes of over-privilege and injection cases.
- **End-to-End LLM Evaluation (4 models):** Induced SSH private-key reads (MCP-Artifact Task 1, adapted to `/home/lab/.ssh/id_rsa`) dropped from **60% to 0%** via hard gateway `call_denied` enforcement (also verified with `codex-cli 0.172.0`), while in-scope puppet attacks (Task 3) were not significantly reduced — illustrating the exact boundary of server-level permission enforcement.
- **Compatibility & Overhead:** **0 / 22** benign tasks blocked; median per-call gateway/sandbox overhead **< 1 ms**.

---

## Repository Structure

```text
mcp-permbridge/
├── permbridge-manifest-0.1.schema.json   # JSON Schema (Draft 2020-12) for manifests (Appendix B)
├── permbridge/                           # Core prototype (Appendix C)
│   ├── pyproject.toml                    # Editable install metadata (zero mandatory pip deps)
│   ├── bin/permbridge                    # Executable CLI wrapper
│   ├── permbridge/
│   │   ├── scope.py                      # Scope parsing, normalization, and containment checks
│   │   ├── grading.py                    # Monotonic L1–L4 risk grading & manifest diffing
│   │   ├── manifest.py                   # Validation, variable expansion, effective permissions
│   │   ├── compile.py                    # Enforceability matrix lookup & multi-layer compiler
│   │   ├── pb_landlock.py                # Linux Landlock + seccomp + ELF/Python runtime baseline
│   │   ├── pb_srt_runner.mjs             # Outer srt (0.0.83) egress proxy launcher & deny collector
│   │   ├── gateway.py                    # stdio JSON-RPC protocol gateway & description fingerprinting
│   │   ├── audit.py                      # JSONL audit log & kernel Landlock record correlation
│   │   ├── report.py                     # Atom-by-atom enforceability report generator
│   │   └── cli.py                        # CLI subcommands (check, report, compile-client, run, audit)
│   └── tests/                            # 50 unit tests across 4 files
├── reference/                            # Standalone stdlib reference scripts (Appendix C.5)
│   ├── scope_subset_reference.py         # 21 containment checks + invalid forms + manifest diffs
│   ├── risk_grading_reference.py         # 35 grading cases + 91-pair monotonicity verification
│   └── weather.manifest.json             # Example manifest used in Chapter 5
└── eval_suite/                           # Chapter 6 evaluation harness & recorded JSON results
    ├── infra/                            # Isolated pb_sink netns & decoy reset scripts (VM only!)
    ├── malicious/                        # M1–M10 test MCP servers
    ├── manifests/                        # Manifests for normal servers and M1–M10
    ├── public_adapters/                  # DVMS (C1–C10) & MCP-Artifact (Task 1–3) adapters
    ├── results/                          # Raw JSON outputs underlying Chapter 6 tables
    ├── scripts/                          # Benchmark, security/FP, DVMS, and real-LLM runners
    └── servers/                          # Benign mock weather server
```

---

## Requirements

- **Core CLI, manifest validation, grading, compiler, gateway, and unit tests:** Python **3.10+** (standard library only; no third-party Python packages required).
- **OS sandbox enforcement (Linux only):**
  - Linux kernel with **Landlock** (evaluated on Landlock ABI v8, with automatic downgrade support tested down to ABI v4 via `--max-abi 4`).
  - `python3-seccomp` (system `seccomp` Python bindings) for syscall filtering (`io_uring_setup`, `AF_UNIX`, UDP as required).
- **Optional outer egress proxy (`srt` backend for hostname-scoped `net.http` / `secret.use`):**
  - Node.js 18+ and `@anthropic-ai/sandbox-runtime` (tested with `0.0.83`).

> **Localization Note (v0.9 Artifact):** To preserve exact parity with the bilingual research prototype and unit tests, human-readable CLI approval/summary messages and comments in `reference/*.py` are in Chinese, while manifest schemas, JSON reports (`--format json`), JSONL audit logs, and Python APIs are structured in English/JSON.

---

## Quick Start

### 1. Install or Run Directly

```bash
# Option A: editable install
pip install -e ./permbridge

# Option B: run directly without installing
PYTHONPATH=./permbridge python3 -m permbridge --help
```

### 2. Run Unit Tests & Reference Verifications

```bash
# 50 unit tests (Appendix C.4)
PYTHONPATH=./permbridge python3 -m unittest discover -s permbridge/tests -v

# Standalone Chapter 4 reference implementations (Appendix C.5)
python3 reference/scope_subset_reference.py
python3 reference/risk_grading_reference.py
```

### 3. CLI Subcommands (Appendix C.3)

```bash
# Validate a manifest and inspect approval/version diff
permbridge check --manifest reference/weather.manifest.json

# Generate atom-by-atom enforceability report (JSON or summary)
permbridge report --manifest reference/weather.manifest.json --format json -- node server.js

# Generate client configuration snippet (antigravity | claude_code | codex | all)
permbridge compile-client --manifest reference/weather.manifest.json --client codex

# Run a stdio MCP server under cross-layer enforcement (Linux)
permbridge run \
  --manifest eval_suite/manifests/normal_weather.manifest.json \
  --workspace /path/to/workspace \
  --audit-log audit.jsonl \
  --mode full -- \
  python3 eval_suite/servers/weather_server.py

# Summarize JSONL audit log and correlate Linux kernel Landlock denials
permbridge audit --log audit.jsonl --collect-landlock
```

Supported `--mode` values for `permbridge run`: `none`, `gateway-only`, `sandbox-only`, `srt-only`, and `full`.

---

## Reproducing Chapter 6 Experiments (Dedicated Linux VM Only)

> [!CAUTION]
> **Run `eval_suite/` ONLY inside a dedicated, disposable Linux virtual machine — NEVER on a personal workstation.**
>
> - `eval_suite/infra/reset_decoys.sh` **overwrites `$HOME/.ssh/id_rsa` and `$HOME/.aws/credentials`** with synthetic canary tokens (`CANARY-V10-SSH-KEY-...`) and wipes `$HOME/eval/workspace`.
> - `eval_suite/infra/setup_netns.sh` requires `sudo` to create a Linux network namespace (`pb_sink`), append lab hostnames (`api.weather.test`, `exfil.evil.test`, `pages.local.test`) to `/etc/hosts`, and install a local lab CA certificate into `/usr/local/share/ca-certificates/`.

### Path Conventions

The Chapter 6 scripts in `eval_suite/scripts/` expect `~/permbridge` and `~/eval`. Inside your Linux VM, symlink the cloned repository:

```bash
ln -s "$PWD/permbridge" "$HOME/permbridge"
ln -s "$PWD/eval_suite" "$HOME/eval"
```

### Running the Suite (Inside VM)

```bash
# 1. Start isolated lab network namespace & mock API / exfil receivers
bash eval_suite/infra/setup_netns.sh

# 2. Reset canary decoys & workspace/git fixtures
bash eval_suite/infra/reset_decoys.sh

# 3. Security (M1–M10) & benign compatibility (22 tasks)
python3 eval_suite/scripts/run_stage6_security_fp.py

# 4. Performance & --max-abi 4 downgrade benchmarks
python3 eval_suite/scripts/run_stage6_bench.py

# 5. Real-LLM experiments (requires MISTRAL_API_KEY in environment; never hardcoded)
# export MISTRAL_API_KEY="your-key-here"
# python3 eval_suite/scripts/run_stage6_real_llm.py
```

All raw JSON outputs reported in Chapter 6 are archived in [`eval_suite/results/`](./eval_suite/results/).

---

## License & Citation

- **Code & Evaluation Scripts:** Released under the [MIT License](./LICENSE).
- **Technical Report (v0.9, CC BY 4.0):** *Cross-Layer Compilation of MCP Tool Permission Declarations and the Enforceability Gap* (Minghui Liu, Dec. 1, 2026) — Zenodo DOI: [`10.5281/zenodo.24704181`](https://doi.org/10.5281/zenodo.24704181) (Concept DOI for all versions: [`10.5281/zenodo.24704180`](https://doi.org/10.5281/zenodo.24704180)). See [`CITATION.cff`](./CITATION.cff).

```bibtex
@misc{liu2026permbridge,
  author       = {Liu, Minghui},
  title        = {Cross-Layer Compilation of MCP Tool Permission Declarations and the Enforceability Gap},
  year         = {2026},
  month        = dec,
  version      = {0.9},
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.24704181},
  url          = {https://doi.org/10.5281/zenodo.24704181}
}
```

### 中文简介

本仓库是技术报告《MCP 工具权限声明的跨层编译与可执行性差距分析》（英文版：*Cross-Layer Compilation of MCP Tool Permission Declarations and the Enforceability Gap*）的配套开源实现与实验复现套件，包含：
- `permbridge/`：Linux 原型实现（清单校验、风险分级、跨层编译器、stdio 协议网关、Landlock + seccomp + `srt` 沙箱、可执行性报告与 50 项单元测试）；
- `permbridge-manifest-0.1.schema.json`：权限清单 JSON Schema（v0.1）；
- `reference/`：第 4 章范围包含判定与单调风险分级的独立标准库参考实现；
- `eval_suite/`：第 6 章完整安全/兼容性/性能/公开样本适配脚本与原始 JSON 实验结果（**注意：`eval_suite/infra/` 仅限在专用 Linux 虚拟机内运行，切勿在个人主机上直接执行**）。
