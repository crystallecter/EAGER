# EAGER R3 source layout

| Source location | Component |
| --- | --- |
| `analysis/module-inventory/inventory_built_modules.py` | Lists built kernel modules from Kbuild artifacts. |
| `analysis/interface-recovery/audit_module_interfaces.py` | Audits candidate registration sites and records their source locations. |
| `analysis/constraint-inference/` | Contains the Clang Static Analyzer checker sources (`EagerAnalysis.cpp`, `EagerAnalysisTable4.cpp`, and `EagerAnalysisWrapper.cpp`) and their `CMakeLists.txt`. |
