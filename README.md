# EAGER

EAGER is a source release for recovering loadable kernel-module interfaces and
constraints and using the recovered models for fuzzing. The repository contains
the static-analysis components, the Syzkaller integration, and the rootfs module
loading support.

This repository contains source code only. Benchmark inputs, generated models,
kernel builds, and experimental outputs are not included.

## Repository layout

| Path | Contents |
| --- | --- |
| `analysis/module-inventory/` | Builds a read-only inventory of `.ko` artifacts from Kbuild output. |
| `analysis/interface-recovery/` | Audits candidate user-interface registration sites and records source provenance. |
| `analysis/constraint-inference/` | Clang Static Analyzer checker sources and their CMake build definition. |
| `fuzzer/` | EAGER model export, Syzkaller targeted-corpus integration, build helpers, and campaign runners. |
| `module-loading/` | Rootfs builders that load target modules with dependency ordering and boot-time verification. |
| `provenance/` | SHA-256 checksums for the source files in this repository. |

## Analysis components

### Module inventory

```bash
python3 analysis/module-inventory/inventory_built_modules.py \
  --build-dir KERNEL_BUILD \
  --modules-order KERNEL_BUILD/modules.order \
  --source-root KERNEL_SOURCE \
  --output out/module-inventory.json
```

### Interface recovery

```bash
python3 analysis/interface-recovery/audit_module_interfaces.py --help
```

### Constraint inference

The checker is built as a Clang Static Analyzer plugin. LLVM and Clang
development packages with CMake configuration files are required.

```bash
cmake -S analysis/constraint-inference -B build/checker \
  -DEAGER_ANALYSIS_SOURCE=EagerAnalysis.cpp
cmake --build build/checker
```

`EagerAnalysisTable4.cpp` and `EagerAnalysisWrapper.cpp` can be selected with
`-DEAGER_ANALYSIS_SOURCE=...`.

## Fuzzing and module loading

The fuzzer side exports EAGER models as Syzkaller descriptions, integrates a
module-targeted corpus feedback patch into Syzkaller, and prepares reproducible
campaign configurations. The module-loading side stages signed modules in a
rootfs and installs a boot script (`/etc/init.d/S30r3_modules`) that loads them
in dependency order before fuzzing starts. See `fuzzer/README.md` and
`module-loading/README.md`.

## Third-party code

`fuzzer/syzkaller-target-corpus.patch` modifies Syzkaller at commit
`cf25e2c2a28647d60ca5aa9f701d86de5207bc26`, which is distributed under the
Apache License 2.0. A copy of that license is provided in
`fuzzer/LICENSE.syzkaller`.
