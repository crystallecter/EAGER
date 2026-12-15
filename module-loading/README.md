# Module loading

The fuzzer runs in a guest rootfs in which target kernel modules must be loaded
before execution. These scripts stage modules into the rootfs and install a
boot-time loader.

## Contents

| Path | Purpose |
| --- | --- |
| `prepare_module_coverage_rootfs.py` | Resolves the module dependency closure, signs modules if needed, stages them in `/root/modules`, installs `/etc/init.d/S30r3_modules`, and records a hashed environment manifest. |
| `prepare_fuzz_rootfs.sh` | Builds the fuzzing rootfs for the fixed target module set (`zsmalloc`, `rfkill`, `slhc`, `ppp_generic`, `zram`) and records hashes in `environment.json`. |
| `validate_module_coverage_rootfs.py` | Boots the prepared rootfs under QEMU and verifies the actually loaded module set and module text addresses. |

The generated `/etc/init.d/S30r3_modules` mounts sysfs/debugfs and runs `insmod`
for each staged module in dependency order, logging `MODULE_LOAD_OK` or
`MODULE_LOAD_FAILED`.

## Usage

```bash
python3 module-loading/prepare_module_coverage_rootfs.py \
  --root /root/eager-r3 \
  --selection SELECTION.json \
  --template ROOTFS_TEMPLATE.ext4 \
  --output out/rootfs
```

```bash
bash module-loading/prepare_fuzz_rootfs.sh \
  /root/eager-r3 ROOTFS_TEMPLATE.ext4 out/rootfs PROTOCOL_SHA256
```

The builders require `e2fsck` and `debugfs` from e2fsprogs, a kernel build
containing `scripts/sign-file` and `certs/`, `modinfo`, and `llvm-size` for the
coverage rootfs builder. The validation script additionally requires
`qemu-system-aarch64` and an SSH key for the guest. The scripts keep the
experiment's default `/root/eager-r3` paths; adjust the arguments when using a
different checkout.
