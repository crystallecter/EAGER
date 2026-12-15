#!/usr/bin/env python3
"""Run and monitor the frozen EAGER/KSG 24-hour fuzzing matrix."""
import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import re
import signal
import subprocess
import time
import urllib.request
from pathlib import Path


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def atomic_json(path: Path, value: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2) + "\n")
    tmp.replace(path)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def process_tree(root_pid: int) -> list[tuple[int, str]]:
    children: dict[int, list[int]] = {}
    commands: dict[int, str] = {}
    for item in Path("/proc").iterdir():
        if not item.name.isdigit():
            continue
        try:
            raw = (item / "stat").read_text()
            rest = raw[raw.rfind(")") + 2:].split()
            pid = int(item.name)
            parent = int(rest[1])
            cmd = (item / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
            children.setdefault(parent, []).append(pid)
            commands[pid] = cmd
        except (OSError, ValueError, IndexError):
            continue
    found = []
    pending = [root_pid]
    seen = set()
    while pending:
        pid = pending.pop(0)
        if pid in seen:
            continue
        seen.add(pid)
        if pid in commands:
            found.append((pid, commands[pid]))
        pending.extend(children.get(pid, []))
    return found


def terminate_process_tree(root_pid: int, sig: int) -> None:
    members = process_tree(root_pid)
    # Stop leaves first so QEMU/executor children cannot outlive the manager.
    for pid, _ in reversed(members):
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass


def group_stats(root_pid: int) -> dict:
    members = process_tree(root_pid)
    if not members:
        return {"rss_kib": 0, "cpu_percent": 0.0, "process_count": 0}
    pid_arg = ",".join(str(pid) for pid, _ in members)
    try:
        result = subprocess.run(
            ["ps", "-o", "rss=,pcpu=", "-p", pid_arg], check=True,
            capture_output=True, text=True, timeout=10)
    except Exception as exc:
        return {"error": str(exc), "rss_kib": None, "cpu_percent": None, "process_count": 0}
    rss = 0
    cpu = 0.0
    count = 0
    for line in result.stdout.splitlines():
        cols = line.split()
        if len(cols) < 2:
            continue
        try:
            rss += int(cols[0])
            cpu += float(cols[1])
            count += 1
        except ValueError:
            continue
    return {"rss_kib": rss, "cpu_percent": round(cpu, 2), "process_count": count}


def qemu_forward_port(root_pid: int) -> int | None:
    pattern = re.compile(r"hostfwd=tcp:127\.0\.0\.1:(\d+)-:22")
    for pid, cmd in process_tree(root_pid):
        if "qemu-system-aarch64" not in cmd:
            continue
        match = pattern.search(cmd)
        if match:
            return int(match.group(1))
    return None


def guest_layout(pgid: int, ssh_key: str, deadline: float) -> dict:
    remote = (
        "awk '$3==\"start_kernel\" {print \"START_KERNEL=\"$1; exit}' /proc/kallsyms; "
        "for m in rfkill ppp_generic zram; do "
        "printf '%s=' \"$m\"; cat /sys/module/$m/sections/.text 2>/dev/null; done"
    )
    last_error = "guest not ready"
    while time.monotonic() < deadline:
        try:
            os.kill(pgid, 0)
        except ProcessLookupError:
            raise RuntimeError("manager exited before the first guest layout was collected")
        port = qemu_forward_port(pgid)
        if port is None:
            last_error = "QEMU SSH forward not found"
            time.sleep(5)
            continue
        try:
            run = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                 "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
                 "-i", ssh_key, "-p", str(port), "root@127.0.0.1", remote],
                capture_output=True, text=True, timeout=12)
            values = {}
            for line in run.stdout.splitlines():
                if "=" in line:
                    key, value = line.strip().split("=", 1)
                    values[key] = value.strip()
            modules = {name: values.get(name) for name in ("rfkill", "ppp_generic", "zram")}
            if run.returncode == 0 and values.get("START_KERNEL") and all(modules.values()):
                return {
                    "captured_at": utc_now(),
                    "qemu_ssh_forward_port": port,
                    "runtime_start_kernel": "0x" + values["START_KERNEL"].removeprefix("0x"),
                    "module_runtime_text_bases": {
                        name: "0x" + value.removeprefix("0x") for name, value in modules.items()
                    },
                }
            last_error = run.stderr[-500:] or run.stdout[-500:] or f"ssh exit {run.returncode}"
        except Exception as exc:
            last_error = str(exc)
        time.sleep(5)
    raise TimeoutError(last_error)


def fetch_rawcover(url: str, destination: Path) -> tuple[int, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "eager-r3-measurement/1"})
    with urllib.request.urlopen(request, timeout=90) as response:
        data = response.read()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    pcs = set()
    for line in data.decode(errors="replace").splitlines():
        try:
            pcs.add(int(line.strip(), 0))
        except ValueError:
            continue
    return len(pcs), hashlib.sha256(data).hexdigest()


def score_snapshot(campaign: dict, layout: dict, rawcover: Path, root: Path,
                   output: Path, formal: bool) -> dict:
    version = campaign["version"]
    build = Path(campaign["kernel_image"]).parents[3]
    llvm_nm = root / "LLVM-19.1.0-Linux-X64/bin/llvm-nm"
    nm = subprocess.run([str(llvm_nm), "-n", str(build / "vmlinux")],
                        check=True, capture_output=True, text=True)
    link_start = next(("0x" + line.split()[0] for line in nm.stdout.splitlines()
                       if len(line.split()) >= 3 and line.split()[2] == "start_kernel"), None)
    if not link_start:
        raise RuntimeError(f"start_kernel not found in {build}/vmlinux")
    module_args = []
    for name, elf in campaign["module_elfs"].items():
        base = layout["module_runtime_text_bases"][name]
        module_args.extend(["--module", f"{name}={base},{elf}"])
    scorer = root / "src/score_syzkaller_target_pcs.py"
    command = [
        "python3", str(scorer), "--rawcover", str(rawcover),
        "--runtime-start-kernel", layout["runtime_start_kernel"],
        "--link-start-kernel", link_start,
        "--run-id", campaign["run_id"],
        "--protocol-sha256", campaign["protocol_sha256"],
        "--output", str(output), *module_args,
    ]
    if formal:
        command.append("--formal")
    subprocess.run(command, check=True, capture_output=True, text=True)
    return json.loads(output.read_text())


def save_campaign_state(out: Path, state: dict) -> None:
    atomic_json(out / "run-state.json", state)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path("/root/eager-r3"))
    parser.add_argument("--duration-seconds", type=int, default=86400)
    parser.add_argument("--sample-seconds", type=int, default=60)
    parser.add_argument("--coverage-seconds", type=int, default=3600)
    args = parser.parse_args()
    matrix = json.loads(args.matrix.read_text())
    if matrix.get("protocol_sha256") != "ef3c80d467817b489a84b6a399ba3d35aea46a3fefe4f48841722e4fbf21875e":
        raise RuntimeError("matrix does not use frozen v1.4 protocol")
    root = args.root.resolve()
    entries = matrix["campaigns"]
    formal_run = args.duration_seconds == 86400 and len(entries) == 24
    pids: dict[str, subprocess.Popen] = {}
    states: dict[str, dict] = {}
    log_files = {}
    for campaign in entries:
        run_id = campaign["run_id"]
        out = Path(campaign["manager_config"]).parent
        state_file = out / "run-state.json"
        if state_file.exists():
            old = json.loads(state_file.read_text())
            old_pid = old.get("manager_pid")
            if old_pid:
                try:
                    os.kill(int(old_pid), 0)
                    raise RuntimeError(f"campaign {run_id} already has a live PID {old_pid}")
                except ProcessLookupError:
                    pass
        config = json.loads(Path(campaign["manager_config"]).read_text())
        http_port = int(config["http"].rsplit(":", 1)[1])
        log = (out / "manager.log").open("ab", buffering=0)
        command = [
            "taskset", "-c", ",".join(map(str, campaign["host_cpu_affinity"])),
            campaign["manager_binary"], "-config", campaign["manager_config"],
            "-bench", str(out / "bench.json"),
        ]
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log,
                                stderr=subprocess.STDOUT, start_new_session=True)
        start_wall = time.time()
        start_monotonic = time.monotonic()
        state = {
            "schema": "eager-r3-formal-fuzz-run-state-v1",
            "formal_measurement": formal_run,
            "run_id": run_id,
            "status": "starting",
            "started_at": utc_now(),
            "started_epoch": start_wall,
            "deadline_epoch": start_wall + args.duration_seconds,
            "started_monotonic": start_monotonic,
            "deadline_monotonic": start_monotonic + args.duration_seconds,
            "duration_clock": "monotonic",
            "duration_seconds": args.duration_seconds,
            "manager_pid": proc.pid,
            "process_group": proc.pid,
            "manager_http_port": http_port,
            "host_cpu_affinity": campaign["host_cpu_affinity"],
            "manager_config_sha256": campaign["manager_config_sha256"],
        }
        pids[run_id] = proc
        states[run_id] = state
        log_files[run_id] = log
        save_campaign_state(out, state)
        print(f"START {run_id} pid={proc.pid} cpus={campaign['host_cpu_affinity']}", flush=True)

    # Capture the first VM's module bases. Syzkaller canonicalizes PCs from later
    # QEMU restarts against this initial module layout.
    by_id = {entry["run_id"]: entry for entry in entries}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(entries))) as pool:
        futures = {
            run_id: pool.submit(guest_layout, proc.pid,
                                "/root/android_fuzz/bullseye.id_rsa",
                                time.monotonic() + 900)
            for run_id, proc in pids.items()
        }
        for run_id, future in futures.items():
            campaign = by_id[run_id]
            out = Path(campaign["manager_config"]).parent
            try:
                layout = future.result()
                atomic_json(out / "initial-vm-layout.json", layout)
                states[run_id]["status"] = "running"
                states[run_id]["initial_vm_layout_sha256"] = sha(out / "initial-vm-layout.json")
                print(f"READY {run_id} ssh_port={layout['qemu_ssh_forward_port']}", flush=True)
            except Exception as exc:
                states[run_id]["status"] = "vm_start_failed"
                states[run_id]["startup_error"] = str(exc)
                print(f"START_FAILED {run_id}: {exc}", flush=True)
            save_campaign_state(out, states[run_id])

    next_coverage = {run_id: time.monotonic() for run_id in pids}
    while True:
        now_monotonic = time.monotonic()
        active = False
        for campaign in entries:
            run_id = campaign["run_id"]
            proc = pids[run_id]
            state = states[run_id]
            out = Path(campaign["manager_config"]).parent
            pgid = state["process_group"]
            alive = proc.poll() is None
            if alive:
                active = True
            elif state["status"] in ("running", "starting"):
                state["status"] = "manager_exited_early"
                state["exit_code"] = proc.returncode
                state["ended_at"] = utc_now()
                save_campaign_state(out, state)

            sample = {
                "timestamp": utc_now(),
                "elapsed_seconds": round(now_monotonic - state["started_monotonic"], 1),
                "manager_alive": alive,
                **group_stats(pgid),
            }
            with (out / "resource-samples.jsonl").open("a") as f:
                f.write(json.dumps(sample) + "\n")

            if alive and state["status"] == "running" and now_monotonic >= next_coverage[run_id]:
                elapsed = now_monotonic - state["started_monotonic"]
                rawcover = out / "rawcover" / f"snapshot-{int(elapsed):06d}s.txt"
                url = f"http://127.0.0.1:{state['manager_http_port']}/rawcover"
                try:
                    pc_count, raw_sha = fetch_rawcover(url, rawcover)
                    layout = json.loads((out / "initial-vm-layout.json").read_text())
                    score = score_snapshot(campaign, layout, rawcover, root,
                                           rawcover.with_suffix(".score.json"), formal_run)
                    row = {
                        "timestamp": utc_now(),
                        "elapsed_seconds": round(elapsed, 1),
                        "raw_unique_pc_count": pc_count,
                        "target_unique_pc_count": score["target_module_unique_pc_count"],
                        "target_module_pc_counts": {
                            module["module"]: module["pc_count"] for module in score["modules"]
                        },
                        "rawcover_sha256": raw_sha,
                    }
                    with (out / "coverage-timeseries.jsonl").open("a") as f:
                        f.write(json.dumps(row) + "\n")
                    state["last_coverage_snapshot"] = str(rawcover)
                    state["last_target_unique_pc_count"] = row["target_unique_pc_count"]
                    next_coverage[run_id] = now_monotonic + args.coverage_seconds
                except Exception as exc:
                    row = {"timestamp": utc_now(), "elapsed_seconds": round(elapsed, 1),
                           "status": "snapshot_failed", "error": str(exc)}
                    with (out / "coverage-timeseries.jsonl").open("a") as f:
                        f.write(json.dumps(row) + "\n")
                    next_coverage[run_id] = now_monotonic + min(args.coverage_seconds, 300)

            if alive and now_monotonic >= state["deadline_monotonic"]:
                final_path = out / "rawcover" / "rawcover-final.txt"
                try:
                    pc_count, raw_sha = fetch_rawcover(
                        f"http://127.0.0.1:{state['manager_http_port']}/rawcover", final_path)
                    layout = json.loads((out / "initial-vm-layout.json").read_text())
                    score = score_snapshot(campaign, layout, final_path, root,
                                           out / "target-pc-score.json", formal_run)
                    state["final_rawcover_sha256"] = raw_sha
                    state["final_raw_unique_pc_count"] = pc_count
                    state["final_target_unique_pc_count"] = score["target_module_unique_pc_count"]
                    state["final_module_pc_counts"] = {
                        module["module"]: module["pc_count"] for module in score["modules"]
                    }
                    state["status"] = "completed"
                    state["ended_at"] = utc_now()
                except Exception as exc:
                    state["status"] = "final_snapshot_failed"
                    state["final_snapshot_error"] = str(exc)
                terminate_process_tree(pgid, signal.SIGTERM)
                try:
                    proc.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    terminate_process_tree(pgid, signal.SIGKILL)
                state["exit_code"] = proc.poll()
                save_campaign_state(out, state)
                print(f"END {run_id} status={state['status']} target_pcs={state.get('final_target_unique_pc_count')}", flush=True)
            elif alive:
                save_campaign_state(out, state)

        if all(proc.poll() is not None for proc in pids.values()):
            break
        time.sleep(args.sample_seconds)

    for log in log_files.values():
        log.close()
    summary = {
        "schema": "eager-r3-formal-fuzz-matrix-run-v1",
        "formal_measurement": formal_run,
        "matrix": str(args.matrix.resolve()),
        "matrix_sha256": sha(args.matrix),
        "protocol_sha256": matrix["protocol_sha256"],
        "completed_at": utc_now(),
        "campaigns": [
            {"run_id": run_id, "status": state["status"],
             "final_target_unique_pc_count": state.get("final_target_unique_pc_count")}
            for run_id, state in states.items()
        ],
    }
    atomic_json(args.matrix.parent / "matrix-run-summary.json", summary)
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
