#!/usr/bin/env python3
"""Build a hash-recorded rootfs for the frozen module-coverage target set."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*command: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(command, check=check, capture_output=True, text=True)


def normalize(name: str) -> str:
    return name.replace("-", "_")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/root/eager-r3"))
    parser.add_argument("--selection", type=Path, required=True)
    parser.add_argument("--template", type=Path, default=Path("/root/android_fuzz/all_images/rootfs.ext4"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    e2fsprogs_path = os.environ.get("E2FSPROGS_PATH")
    if e2fsprogs_path:
        os.environ["PATH"] = e2fsprogs_path + os.pathsep + os.environ["PATH"]
    e2fsck = shutil.which("e2fsck")
    debugfs = shutil.which("debugfs")
    if not e2fsck or not debugfs:
        raise RuntimeError("e2fsck and debugfs are required")

    root, selection = args.root.resolve(), args.selection.resolve()
    spec = json.loads(selection.read_text())
    version = spec["selection"]["primary_version"]
    if version != "android16-6.12":
        raise RuntimeError(f"coverage rootfs builder is configured for android16-6.12, got {version}")
    build = root / "kernel-builds-kcov-v4" / version
    if args.output.exists():
        raise FileExistsError(f"refusing to overwrite {args.output}")

    module_files = {}
    for path in build.rglob("*.ko"):
        result = run("/usr/sbin/modinfo", "-F", "name", str(path))
        name = normalize(result.stdout.strip())
        if name:
            if name in module_files:
                raise RuntimeError(f"duplicate module name {name}: {module_files[name]} and {path}")
            module_files[name] = path

    targets = []
    for row in spec["selection"]["selected_modules"]:
        module = normalize(row["module"])
        path = root / row["runtime_module_artifact"]
        if not path.is_file() or sha(path) != row["runtime_module_sha256"]:
            raise RuntimeError(f"selected runtime module hash mismatch: {path}")
        name = normalize(run("/usr/sbin/modinfo", "-F", "name", str(path)).stdout.strip())
        if name != module or module_files.get(name) != path:
            raise RuntimeError(f"runtime module identity mismatch: {module} -> {name} ({path})")
        targets.append(module)

    builtins = {
        normalize(Path(line.strip()).stem)
        for line in (build / "modules.builtin").read_text(errors="replace").splitlines()
        if line.strip()
    }
    load_order, dependency_map, visited = [], {}, set()

    def visit(name: str) -> None:
        name = normalize(name)
        if name in visited or (name in builtins and name not in module_files):
            return
        path = module_files.get(name)
        if path is None:
            raise RuntimeError(f"module dependency is neither built-in nor available as .ko: {name}")
        visited.add(name)
        deps = [normalize(x) for x in run("/usr/sbin/modinfo", "-F", "depends", str(path)).stdout.strip().split(",") if x]
        dependency_map[name] = deps
        for dep in deps:
            visit(dep)
        load_order.append(name)

    for module in targets:
        visit(module)

    output = args.output.resolve()
    output.mkdir(parents=True)
    staged = output / "modules"
    staged.mkdir()
    image = output / "rootfs.ext4"
    shutil.copy2(args.template, image)
    repair = run(e2fsck, "-fy", str(image), check=False)
    (output / "e2fsck-repair.log").write_text(repair.stdout + repair.stderr)
    if repair.returncode > 1:
        raise RuntimeError(f"e2fsck repair failed: {repair.returncode}")

    rows = []
    for name in load_order:
        source = module_files[name]
        dest = staged / source.name
        shutil.copy2(source, dest)
        signed = b"~Module signature appended~" in dest.read_bytes()
        if not signed:
            run(str(build / "scripts/sign-file"), "sha256", str(build / "certs/signing_key.pem"),
                str(build / "certs/signing_key.x509"), str(dest))
            signed = b"~Module signature appended~" in dest.read_bytes()
        if not signed:
            raise RuntimeError(f"module signing failed: {name}")
        size_output = run("/usr/bin/llvm-size", "-A", str(source)).stdout
        text_size = next((int(line.split()[1]) for line in size_output.splitlines()
                          if len(line.split()) >= 2 and line.split()[0] == ".text"), None)
        if text_size is None:
            raise RuntimeError(f"module has no .text section: {source}")
        rows.append({"name": name, "path": str(source.relative_to(root)), "sha256": sha(source),
                     "staged_path": str(dest), "staged_sha256": sha(dest),
                     "text_bytes": text_size})

    listing = run(debugfs, "-R", "ls -l /root/modules", str(image), check=False).stdout
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[-1] not in {".", ".."}:
            run(debugfs, "-w", "-R", f"rm /root/modules/{fields[-1]}", str(image), check=False)
    for row in rows:
        run(debugfs, "-w", "-R", f"write {row['staged_path']} /root/modules/{Path(row['staged_path']).name}", str(image))

    run(debugfs, "-w", "-R", "rm /etc/init.d/S99load_modules", str(image), check=False)
    run(debugfs, "-w", "-R", "rm /etc/init.d/S30r3_modules", str(image), check=False)
    loader = "\n".join([
        "#!/bin/sh", "mount -t sysfs sysfs /sys 2>/dev/null || true",
        "mkdir -p /sys/kernel/debug", "mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true",
        *[f'if insmod "/root/modules/{Path(row["staged_path"]).name}"; then echo MODULE_LOAD_OK {row["name"]}; else echo MODULE_LOAD_FAILED {row["name"]}; fi' for row in rows],
        "mkdir -p /dev", "[ -e /dev/rfkill ] || mknod -m 0600 /dev/rfkill c 10 242 2>/dev/null || true", "",
    ])
    loader_path = output / "S30r3_modules"
    loader_path.write_text(loader)
    loader_path.chmod(0o755)
    run(debugfs, "-w", "-R", f"write {loader_path} /etc/init.d/S30r3_modules", str(image))
    run(debugfs, "-w", "-R", "set_inode_field /etc/init.d/S30r3_modules mode 0100755", str(image))

    fsck = run(e2fsck, "-fn", str(image), check=False)
    (output / "e2fsck.log").write_text(fsck.stdout + fsck.stderr)
    if fsck.returncode != 0:
        raise RuntimeError(f"rootfs integrity check failed: {fsck.returncode}")
    record = {
        "schema": "eager-r3-module-coverage-rootfs-v1", "formal_measurement": True,
        "selection_manifest": str(selection), "selection_manifest_sha256": sha(selection),
        "version": version, "kernel_build": str(build),
        "kernel_image": str(build / "arch/arm64/boot/Image"),
        "kernel_image_sha256": sha(build / "arch/arm64/boot/Image"),
        "kernel_config_sha256": sha(build / ".config"),
        "rootfs_template": str(args.template), "rootfs_template_sha256": sha(args.template),
        "rootfs_image": str(image), "rootfs_image_sha256": sha(image),
        "module_loader": str(loader_path), "module_loader_sha256": sha(loader_path),
        "target_modules": targets, "dependency_closure_load_order": load_order,
        "dependencies": dependency_map, "modules": rows,
        "target_count": len(targets), "closure_module_count": len(load_order),
        "e2fsck_validation": "clean",
    }
    (output / "environment.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({"rootfs": str(image), "rootfs_sha256": record["rootfs_image_sha256"],
                      "targets": len(targets), "closure_modules": len(load_order),
                      "load_order": load_order}, indent=2))


if __name__ == "__main__":
    main()
