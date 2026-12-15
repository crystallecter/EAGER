#!/usr/bin/env bash
set -euo pipefail

root=${1:?usage: prepare_fuzz_rootfs.sh PROJECT_ROOT ROOTFS_TEMPLATE OUTPUT_ROOT PROTOCOL_SHA}
template=${2:?usage: prepare_fuzz_rootfs.sh PROJECT_ROOT ROOTFS_TEMPLATE OUTPUT_ROOT PROTOCOL_SHA}
output_root=${3:?usage: prepare_fuzz_rootfs.sh PROJECT_ROOT ROOTFS_TEMPLATE OUTPUT_ROOT PROTOCOL_SHA}
protocol_sha=${4:?runtime protocol SHA256 required}
kernel_build_root=${KERNEL_BUILD_ROOT:-"$root/kernel-builds-kcov"}
if [[ -n "${E2FSPROGS_PATH:-}" ]]; then
  PATH="$E2FSPROGS_PATH:$PATH"
fi
versions=${FUZZ_VERSIONS:-"android16-6.12 android15-6.6 android14-6.1 android14-5.15"}

for version in $versions; do
  build="$kernel_build_root/$version"
  out="$output_root/$version"
  modules="$out/modules"
  mkdir -p "$modules"
  cp --reflink=auto "$template" "$out/rootfs.ext4"
  set +e
  e2fsck -fy "$out/rootfs.ext4" > "$out/e2fsck-repair.log" 2>&1
  repair_status=$?
  set -e
  if (( repair_status > 1 )); then
    cat "$out/e2fsck-repair.log"
    exit "$repair_status"
  fi

  for rel in mm/zsmalloc.ko net/rfkill/rfkill.ko drivers/net/slip/slhc.ko \
             drivers/net/ppp/ppp_generic.ko drivers/block/zram/zram.ko; do
    module="$build/$rel"
    dest="$modules/$(basename "$module")"
    cp "$module" "$dest"
    if ! grep -aq '~Module signature appended~' "$dest"; then
      "$build/scripts/sign-file" sha256 "$build/certs/signing_key.pem" \
        "$build/certs/signing_key.x509" "$dest"
    fi
    debugfs -w -R "rm /root/modules/$(basename "$dest")" "$out/rootfs.ext4" >/dev/null 2>&1 || true
    debugfs -w -R "write $dest /root/modules/$(basename "$dest")" "$out/rootfs.ext4" >/dev/null
  done

  cat > "$out/S30r3_modules" <<'SH'
#!/bin/sh
mount -t sysfs sysfs /sys 2>/dev/null || true
mkdir -p /sys/kernel/debug
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
for module in zsmalloc rfkill slhc ppp_generic zram; do
    insmod "/root/modules/${module}.ko" || echo "MODULE_LOAD_FAILED ${module}"
done
mkdir -p /dev
[ -e /dev/ppp ] || mknod -m 0600 /dev/ppp c 108 0
[ -e /dev/rfkill ] || mknod -m 0600 /dev/rfkill c 10 242
SH
  chmod 0755 "$out/S30r3_modules"
  debugfs -w -R 'rm /etc/init.d/S99load_modules' "$out/rootfs.ext4" >/dev/null 2>&1 || true
  debugfs -w -R 'rm /etc/init.d/S30r3_modules' "$out/rootfs.ext4" >/dev/null 2>&1 || true
  debugfs -w -R "write $out/S30r3_modules /etc/init.d/S30r3_modules" "$out/rootfs.ext4" >/dev/null
  debugfs -w -R 'set_inode_field /etc/init.d/S30r3_modules mode 0100755' "$out/rootfs.ext4" >/dev/null

  python3 - "$root" "$version" "$template" "$out" "$protocol_sha" "$build" <<'PY'
import hashlib,json,sys
from pathlib import Path
root,version,template,out,protocol_sha,build=sys.argv[1:]
root=Path(root);out=Path(out)
build=Path(build)
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
rows=[]
for p in sorted((out/'modules').glob('*.ko')):
    rows.append({'path':str(p),'sha256':sha(p),'signed':b'~Module signature appended~' in p.read_bytes()})
record={'schema':'eager-r3-kcov-fuzz-rootfs-v1','version':version,
        'protocol_sha256':protocol_sha,'rootfs_template':template,
        'rootfs_template_sha256':sha(template),
        'rootfs_image':str(out/'rootfs.ext4'),'rootfs_image_sha256':sha(out/'rootfs.ext4'),
        'kernel_image':str(build/'arch/arm64/boot/Image'),
        'kernel_image_sha256':sha(build/'arch/arm64/boot/Image'),
        'kernel_config_sha256':sha(build/'.config'),
        'modules':rows,'module_loader':'/etc/init.d/S30r3_modules',
        'module_loader_sha256':sha(out/'S30r3_modules')}
(out/'environment.json').write_text(json.dumps(record,indent=2)+'\n')
print(version,record['rootfs_image_sha256'],len(rows))
PY
  e2fsck -fn "$out/rootfs.ext4" > "$out/e2fsck.log" 2>&1
  python3 - "$out/environment.json" "$out/e2fsck.log" <<'PY'
import hashlib,json,sys
from pathlib import Path
metadata,log=map(Path,sys.argv[1:])
record=json.loads(metadata.read_text())
record['e2fsck_log_sha256']=hashlib.sha256(log.read_bytes()).hexdigest()
record['debugfs_validation']='clean'
metadata.write_text(json.dumps(record,indent=2)+'\n')
PY
done
