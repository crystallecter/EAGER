#!/usr/bin/env python3
"""Prepare reproducible Syzkaller manager configs for the frozen R3 fuzz matrix."""
import argparse
import hashlib
import json
import os
import re
import shutil
from pathlib import Path


PROTOCOL_SHA256 = "ef3c80d467817b489a84b6a399ba3d35aea46a3fefe4f48841722e4fbf21875e"
VERSIONS = ("android16-6.12", "android15-6.6", "android14-6.1", "android14-5.15")
TOOLS = ("EAGER", "KSG")
SEEDS = (103, 211, 307)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cpuset(path: Path) -> set[int]:
    result: set[int] = set()
    for item in path.read_text().strip().split(","):
        if "-" in item:
            lo, hi = map(int, item.split("-", 1))
            result.update(range(lo, hi + 1))
        elif item:
            result.add(int(item))
    return result


def physical_cpus(root: Path) -> dict[int, list[int]]:
    """Return one allowed logical CPU per physical core, grouped by socket."""
    allowed = cpuset(root / "sys/fs/cgroup/cpuset.cpus.effective")
    cores: dict[tuple[int, int], list[int]] = {}
    for cpu in sorted(allowed):
        topology = root / f"sys/devices/system/cpu/cpu{cpu}/topology"
        socket = int((topology / "physical_package_id").read_text())
        core = int((topology / "core_id").read_text())
        cores.setdefault((socket, core), []).append(cpu)
    result: dict[int, list[int]] = {}
    for (socket, _), siblings in sorted(cores.items()):
        result.setdefault(socket, []).append(siblings[0])
    return result


def target_syscalls(tool: str, worktree: Path) -> list[str]:
    name = "eager_r3_eager.txt" if tool == "EAGER" else "ksg_r3_targets.txt"
    desc = worktree / "sys/linux" / name
    if not desc.is_file():
        raise FileNotFoundError(desc)
    calls: set[str] = set()
    # KSG syscall names include repeated "$" components (e.g.
    # ioctl$ioctl$rfkill_...); keep the complete name up to the argument list.
    pattern = re.compile(r"^(openat|read|write|ioctl)(?:\$[^\s(]+)?\(")
    for line in desc.read_text(errors="replace").splitlines():
        match = pattern.match(line.strip())
        if match and re.search(r"rfkill|ppp|zram", line, re.I):
            calls.add(line.strip().split("(", 1)[0])
    if not calls:
        raise RuntimeError(f"no target syscalls parsed from {desc}")
    return sorted(calls)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/root/eager-r3"))
    parser.add_argument("--tools", nargs="+", choices=TOOLS, default=list(TOOLS))
    parser.add_argument("--versions", nargs="+", choices=VERSIONS, default=list(VERSIONS))
    parser.add_argument("--seeds", nargs="+", type=int, choices=SEEDS, default=list(SEEDS))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    protocol = root / "src/runtime-fuzz-protocol-v1.4.json"
    if digest(protocol) != PROTOCOL_SHA256:
        raise RuntimeError("runtime protocol SHA256 differs from the frozen v1.4 protocol")

    allowed_by_socket = physical_cpus(Path("/"))
    sockets = sorted(allowed_by_socket)
    if len(sockets) < 2:
        raise RuntimeError(f"expected at least two allowed NUMA sockets, found {sockets}")
    cores = {socket: allowed_by_socket[socket] for socket in sockets}
    cursor = {socket: 0 for socket in sockets}

    build_root = root / "kernel-builds-kcov-v4"
    rootfs_root = root / "results/r3-fuzz-rootfs-v3"
    output_root = args.output or root / "results/r3-fuzz-formal-v1.4"
    campaigns = []
    index = 0
    for tool in args.tools:
        for version in args.versions:
            for seed in args.seeds:
                base = root / "results/r3-model-candidates-v1.4-formal" / tool / version / f"seed-{seed}"
                score = base / "qemu/candidate-score.json"
                corpus = base / "corpus.db"
                if not score.is_file() or not corpus.is_file():
                    raise FileNotFoundError(f"formal candidate score and corpus are required: {score}, {corpus}")
                score_doc = json.loads(score.read_text())
                if not score_doc.get("formal_measurement"):
                    raise RuntimeError(f"non-formal candidate replay cannot seed campaign: {score}")

                if version == "android14-5.15":
                    build_root_for_version = root / "kernel-builds-kcov-v6-probe"
                    rootfs_root_for_version = root / "results/r3-fuzz-rootfs-v4"
                else:
                    build_root_for_version = build_root
                    rootfs_root_for_version = rootfs_root
                build = build_root_for_version / version
                rootfs_dir = rootfs_root_for_version / version
                worktree = root / f"worktrees/syzkaller-2025-{tool.lower()}-{version}"
                manager = worktree / "bin/syz-manager"
                executor = worktree / "bin/linux_arm64/syz-executor"
                image = rootfs_dir / "rootfs.ext4"
                if not manager.is_file() or not executor.is_file() or not image.is_file():
                    raise FileNotFoundError(f"missing manager, executor, or rootfs: {manager}, {executor}, {image}")

                socket = sockets[index % len(sockets)]
                start = cursor[socket]
                selected = cores[socket][start:start + 4]
                if len(selected) != 4:
                    raise RuntimeError(f"not enough unique physical CPUs on socket {socket}")
                cursor[socket] += 4
                index += 1
                run_id = f"{tool}-{version}-seed{seed}"
                out = output_root / tool / version / f"seed-{seed}"
                workdir = out / "workdir"
                workdir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(corpus, workdir / "corpus.db")
                calls = target_syscalls(tool, worktree)
                manager_config = {
                    "name": f"r3-{run_id.lower()}-v1.4",
                    "target": "linux/arm64",
                    "http": f"127.0.0.1:{59000 + index}",
                    "workdir": str(workdir),
                    "kernel_obj": str(build),
                    "kernel_src": str(root / "targets" / version),
                    "syzkaller": str(worktree),
                    "image": str(image),
                    "sshkey": "/root/android_fuzz/bullseye.id_rsa",
                    "procs": 2,
                    "reproduce": True,
                    "raw_cover": True,
                    "enable_syscalls": calls,
                    "type": "qemu",
                    "vm": {
                        "count": 1,
                        "qemu": "/usr/bin/qemu-system-aarch64",
                        "kernel": str(build / "arch/arm64/boot/Image"),
                        "cmdline": "root=/dev/vda rw console=ttyAMA0 init=/sbin/init ip=dhcp",
                        "qemu_args": "-machine virt,virtualization=on,gic-version=max -cpu max,sve128=on,pauth=off -accel tcg,thread=multi -device virtio-blk-pci,drive=hd0",
                        "image_device": "drive index=0,media=disk,if=none,id=hd0,file=",
                        "network_device": "virtio-net-pci",
                        "cpu": 2,
                        "mem": 2048,
                        "snapshot": True,
                    },
                    "cover": True,
                }
                cfg = out / "manager.json"
                cfg.write_text(json.dumps(manager_config, indent=2) + "\n")
                git_head = os.popen(f"git -C {worktree} rev-parse HEAD 2>/dev/null").read().strip()
                record = {
                    "schema": "eager-r3-formal-fuzz-campaign-v1",
                    "formal_measurement": True,
                    "protocol": str(protocol),
                    "protocol_sha256": PROTOCOL_SHA256,
                    "run_id": run_id,
                    "tool": tool,
                    "version": version,
                    "seed": seed,
                    "duration_seconds": 86400,
                    "host_cpu_affinity": selected,
                    "host_cpu_socket": socket,
                    "guest_vcpus": 2,
                    "guest_memory_mib": 2048,
                    "syzkaller_commit": git_head,
                    "manager_executor_handshake_revision": git_head,
                    "manager_executor_revision_override": True,
                    "flatbuffers_header_version": "24.3.25",
                    "executor_compatibility_adapter": str(root / "src/patch_syzkaller_flatbuffers24.py"),
                    "executor_compatibility_adapter_sha256": digest(root / "src/patch_syzkaller_flatbuffers24.py"),
                    "manager_binary": str(manager),
                    "manager_binary_sha256": digest(manager),
                    "executor_binary": str(executor),
                    "executor_binary_sha256": digest(executor),
                    "manager_config": str(cfg),
                    "manager_config_sha256": digest(cfg),
                    "enabled_target_syscalls": calls,
                    "source_description": str(worktree / "sys/linux" / ("eager_r3_eager.txt" if tool == "EAGER" else "ksg_r3_targets.txt")),
                    "source_description_sha256": digest(worktree / "sys/linux" / ("eager_r3_eager.txt" if tool == "EAGER" else "ksg_r3_targets.txt")),
                    "candidate_score": str(score),
                    "candidate_score_sha256": digest(score),
                    "seed_corpus": str(corpus),
                    "seed_corpus_sha256": digest(corpus),
                    "rootfs": str(image),
                    "rootfs_sha256": digest(image),
                    "kernel_image": str(build / "arch/arm64/boot/Image"),
                    "kernel_image_sha256": digest(build / "arch/arm64/boot/Image"),
                    "kernel_config_sha256": digest(build / ".config"),
                    "module_elfs": {
                        "rfkill": str(build / "net/rfkill/rfkill.ko"),
                        "ppp_generic": str(build / "drivers/net/ppp/ppp_generic.ko"),
                        "zram": str(build / "drivers/block/zram/zram.ko"),
                    },
                    "expected_start_socket_cpu": selected,
                }
                (out / "campaign.json").write_text(json.dumps(record, indent=2) + "\n")
                campaigns.append(record)

    manifest = {
        "schema": "eager-r3-formal-fuzz-matrix-v1",
        "formal_measurement": True,
        "protocol_sha256": PROTOCOL_SHA256,
        "campaign_count": len(campaigns),
        "campaigns": campaigns,
    }
    output_root.mkdir(parents=True, exist_ok=True)
    manifest_path = output_root / "campaign-matrix.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({
        "prepared": len(campaigns),
        "matrix": str(manifest_path),
        "socket_assignments": {str(s): cursor[s] for s in sockets},
        "enabled_calls_per_tool": {
            tool: sorted({call for c in campaigns if c["tool"] == tool for call in c["enabled_target_syscalls"]})
            for tool in args.tools
        },
    }, indent=2))


if __name__ == "__main__":
    main()
