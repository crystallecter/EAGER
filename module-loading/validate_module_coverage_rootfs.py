#!/usr/bin/env python3
"""Boot the module-coverage rootfs and verify its actual loaded module set."""
import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--environment", type=Path, required=True)
    p.add_argument("--ssh-key", type=Path, default=Path("/root/android_fuzz/bullseye.id_rsa"))
    p.add_argument("--port", type=int, default=59301)
    p.add_argument("--timeout", type=int, default=300)
    a = p.parse_args()
    env_path = a.environment.resolve()
    env = json.loads(env_path.read_text())
    root = Path("/root/eager-r3")
    output = env_path.parent
    qemu_log = output / "rootfs-smoke-qemu.log"
    report_path = output / "loaded-modules-verification.json"
    expected = env["dependency_closure_load_order"]
    if any(not re.fullmatch(r"[A-Za-z0-9_]+", m) for m in expected):
        raise RuntimeError("unexpected module identifier in environment manifest")

    qemu = [
        "/usr/bin/qemu-system-aarch64", "-no-reboot", "-accel", "tcg,thread=multi",
        "-machine", "virt,virtualization=on,gic-version=max", "-cpu", "max,sve128=on,pauth=off",
        "-m", "2G", "-smp", "2", "-nographic", "-monitor", "none",
        "-device", "virtio-blk-pci,drive=hd0", "-device", "virtio-net-pci,netdev=net0",
        "-netdev", f"user,id=net0,restrict=on,hostfwd=tcp:127.0.0.1:{a.port}-:22",
        "-drive", f"index=0,media=disk,if=none,id=hd0,file={env['rootfs_image']},format=raw",
        "-snapshot", "-kernel", env["kernel_image"], "-append",
        "root=/dev/vda rw console=ttyAMA0 init=/sbin/init ip=dhcp",
    ]
    remote = (
        "printf 'KERNEL='; uname -r; "
        "awk '$3==\"start_kernel\" {print \"START_KERNEL=0x\"$1; exit}' /proc/kallsyms; "
        "if mountpoint -q /sys/kernel/debug; then echo DEBUGFS=1; else echo DEBUGFS=0; fi; "
        "if test -e /sys/kernel/debug/kcov; then echo KCOV=1; else echo KCOV=0; fi; "
        "awk '{print \"MODULE=\"$1}' /proc/modules; "
        + " ".join(f"printf 'BASE_{m}='; cat /sys/module/{m}/sections/.text 2>/dev/null || true;" for m in expected)
    )
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-o", "UserKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes",
           "-o", "ConnectTimeout=3", "-i", str(a.ssh_key), "-p", str(a.port),
           "root@127.0.0.1", remote]
    proc = None
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    output_doc = None
    try:
        with qemu_log.open("wb") as log:
            proc = subprocess.Popen(qemu, stdin=subprocess.DEVNULL, stdout=log,
                                    stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + a.timeout
        last_error = "guest not ready"
        reply = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited early with code {proc.returncode}")
            try:
                result = subprocess.run(ssh, capture_output=True, text=True, timeout=10)
                if result.returncode == 0 and "START_KERNEL=" in result.stdout:
                    reply = result.stdout
                    break
                last_error = result.stderr[-500:] or result.stdout[-500:]
            except Exception as exc:
                last_error = str(exc)
            time.sleep(2)
        if reply is None:
            raise TimeoutError(last_error)

        proc.terminate()
        proc.wait(timeout=15)
        proc = None

        values = {}
        loaded = []
        for line in reply.splitlines():
            if line.startswith("MODULE="):
                loaded.append(line.split("=", 1)[1].strip())
            elif "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        loaded_set, expected_set = set(loaded), set(expected)
        output_doc = {
            "schema": "eager-r3-module-coverage-rootfs-validation-v1",
            "status": "passed" if loaded_set == expected_set and values.get("DEBUGFS") == "1" and values.get("KCOV") == "1" else "loaded_set_mismatch",
            "rootfs_environment": str(env_path),
            "rootfs_environment_sha256": sha(env_path),
            "rootfs_sha256": sha(Path(env["rootfs_image"])),
            "kernel_image_sha256": env["kernel_image_sha256"],
            "expected_loaded_modules": expected,
            "actual_loaded_modules": sorted(loaded_set),
            "missing_modules": sorted(expected_set - loaded_set),
            "unexpected_modules": sorted(loaded_set - expected_set),
            "kernel_release": values.get("KERNEL"),
            "runtime_start_kernel": values.get("START_KERNEL"),
            "debugfs_mounted": values.get("DEBUGFS") == "1",
            "kcov_available": values.get("KCOV") == "1",
            "module_text_bases": {m: values.get(f"BASE_{m}") for m in expected},
            "guest_report": reply,
            "qemu_log": str(qemu_log),
            "qemu_log_sha256": sha(qemu_log),
            "started_at": started,
            "completed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        }
        report_path.write_text(json.dumps(output_doc, indent=2) + "\n")
        print(json.dumps({"status": output_doc["status"], "loaded": len(loaded_set),
                          "expected": len(expected), "missing": output_doc["missing_modules"],
                          "unexpected": output_doc["unexpected_modules"], "report": str(report_path)}, indent=2))
        if output_doc["status"] != "passed":
            raise RuntimeError("rootfs booted, but loaded-module/KCOV verification failed")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    main()
