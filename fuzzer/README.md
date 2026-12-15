# Fuzzer

This directory contains the fuzzing-side sources of EAGER.

## Contents

| Path | Purpose |
| --- | --- |
| `export_eager_specs.py` | Exports callable Syzkaller models from EAGER path-analysis results and audited interface bindings. Incomplete recovery is kept explicit. |
| `validate_eager_spec_matrix.py` | Compiles generated module models without injecting fallback calls. |
| `syzkaller-target-corpus.patch` | Adds module-targeted corpus feedback to Syzkaller. |
| `build_syzkaller_worktree.sh` | Generates descriptions, builds the Syzkaller manager and executor, and records tool hashes. |
| `patch_syzkaller_flatbuffers24.py` | Adapts the executor to FlatBuffers 24.3.25. |
| `runtime-fuzz-protocol-v1.4.json` | Frozen protocol used by the formal campaign matrix. |
| `prepare_formal_fuzz_matrix.py` | Creates reproducible Syzkaller manager configurations for the EAGER/KSG campaign matrix. |
| `run_formal_fuzz_matrix.py` | Runs and monitors the campaign matrix. |
| `a2-ablation/` | Runner and monitors for the targeted-corpus ablation. |
| `LICENSE.syzkaller` | Apache License 2.0 for the Syzkaller-derived patch. |

## Syzkaller integration

The patch applies to upstream Syzkaller commit
`cf25e2c2a28647d60ca5aa9f701d86de5207bc26`:

```bash
git clone https://github.com/google/syzkaller.git
cd syzkaller
git checkout cf25e2c2a28647d60ca5aa9f701d86de5207bc26
git apply /path/to/eager/fuzzer/syzkaller-target-corpus.patch
```

The patch adds the `target_corpus_calls` manager configuration field. When it is
set, programs containing at least one listed call are treated as targeted for
corpus feedback, while overall coverage is still tracked for comparison. The
manager filters initial candidates and validates that the listed calls are
enabled by the target descriptions.

## Model export and validation

`export_eager_specs.py` consumes a path-analysis manifest, an analysis
directory, and optional command, schema, entry-adapter, and helper-summary
audits. For example:

```bash
python3 fuzzer/export_eager_specs.py \
  --manifest MANIFEST.json \
  --analysis-dir ANALYSIS_DIR \
  --output-dir out/models
```

The generated descriptions are placed in the Syzkaller tree (for the EAGER
campaign, as `sys/linux/eager_r3_eager.txt`) before running `make generate`.
The EAGER experiment inputs and generated models are not bundled in this
repository.

`validate_eager_spec_matrix.py` requires an index file, the generated Syzkaller
validator, a Syzkaller checkout, and an output directory; see its `--help`.

## Build and campaign helpers

`build_syzkaller_worktree.sh WORKTREE` assumes the EAGER experiment layout
under `/root/eager-r3` (override with `EAGER_R3_ROOT`), an arm64 cross compiler,
Go, and FlatBuffers 24.3.25. It generates the syscall tables, applies the
FlatBuffers compatibility adapter, and builds the manager, executor, `prog2c`,
and `db` tools.

`prepare_formal_fuzz_matrix.py` and `run_formal_fuzz_matrix.py` reproduce the
formal 24-hour campaign matrix. They check the protocol SHA-256 and expect the
kernel builds, rootfs images, seed corpora, and candidate scores produced by the
full experiment pipeline. `a2-ablation/` contains the targeted-corpus ablation
runner and its monitors.
