#!/usr/bin/env bash
set -euo pipefail

worktree=${1:?Syzkaller worktree required}
root=${EAGER_R3_ROOT:-/root/eager-r3}
shim=/root/eager-r3/toolchain-shims
mkdir -p "$shim"
ln -sf /usr/bin/aarch64-linux-gnu-gcc-11 "$shim/aarch64-linux-gnu-gcc"
ln -sf /usr/bin/aarch64-linux-gnu-g++-11 "$shim/aarch64-linux-gnu-g++"
export PATH="$shim:/usr/local/go/bin:$PATH"
export TERM=${TERM:-dumb}
cd "$worktree"
for overlay in sys/linux/eager_r3_eager.txt sys/linux/ksg_r3_targets.txt; do
  if [[ -f "$overlay" ]]; then
    touch "$overlay"
  fi
done
make generate
syzkaller_revision=$(git rev-parse HEAD)
# Tool-specific syscall descriptions modify generated files in the worktree.
# Keep the manager/executor wire-compatibility revision at the shared upstream
# commit while compiling each executor against its own generated syscall table.
flatbuffers=/usr/local/include/flatbuffers
grep -q 'FLATBUFFERS_VERSION_MAJOR 24' "$flatbuffers/base.h"
grep -q 'FLATBUFFERS_VERSION_MINOR 3' "$flatbuffers/base.h"
grep -q 'FLATBUFFERS_VERSION_REVISION 25' "$flatbuffers/base.h"
rm -rf executor/_include/flatbuffers
mkdir -p executor/_include/flatbuffers
cp -a "$flatbuffers"/. executor/_include/flatbuffers/
python3 "$root/src/patch_syzkaller_flatbuffers24.py" executor/executor.cc
make manager REV="$syzkaller_revision"
make target TARGETOS=linux TARGETARCH=arm64 REV="$syzkaller_revision"
make prog2c
make db
sha256sum bin/syz-manager bin/linux_arm64/syz-executor \
  bin/linux_arm64/syz-execprog bin/syz-prog2c bin/syz-db
