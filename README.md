# EAGER R3 analysis source snapshot

This repository contains the static analysis sources and aggregate table inputs prepared for the R3 source release.

| Directory | Contents |
| --- | --- |
| `analysis/module-inventory/` | Read-only inventory of built modules from Kbuild artifacts. |
| `analysis/interface-recovery/` | Source-side inventory of candidate registration sites. The audit retains source provenance and labels syntactic matches as candidates. |
| `analysis/constraint-inference/` | Clang Static Analyzer checker sources, checker variants, and their CMake build definition. The CMake project requires LLVM and Clang development packages. |
| `evaluation/tables/` | The LaTeX data for the coverage, ablation, and interface and constraint evaluation tables in R3. |
| `provenance/` | SHA-256 checksums for the staged source files. |

The source snapshot was checked against the archived analysis tree on Chuyf24. The table inputs are copied from the R3 manuscript sources. The source map documents the analysis components that were verified for this snapshot.
