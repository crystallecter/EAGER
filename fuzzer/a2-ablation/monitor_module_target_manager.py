#!/usr/bin/env python3
"""Five-minute manager/QEMU/module/signal monitor; alerts never stop a run."""

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import time
import urllib.request


def proc_info(pid):
    try:
        raw = pathlib.Path(f"/proc/{pid}/stat").read_text()
        rest = raw[raw.rfind(")") + 2 :].split()
        ppid = int(rest[1])
        cmdline = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
        return ppid, cmdline
    except (OSError, ValueError, IndexError):
        return None


def descendants(root):
    processes = {}
    for entry in pathlib.Path("/proc").iterdir():
        if entry.name.isdigit():
            info = proc_info(int(entry.name))
            if info:
                processes[int(entry.name)] = info
    found, frontier = [], [root]
    while frontier:
        parent = frontier.pop()
        children = [pid for pid, (ppid, _) in processes.items() if ppid == parent]
        found.extend(children)
        frontier.extend(children)
    return processes, found


def manager_log_stats(path):
    latest = None
    try:
        lines = pathlib.Path(path).read_text(errors="replace").splitlines()
    except OSError:
        return {"signal": None, "overall_signal": None, "pc_coverage": None, "exec_total": None}
    for line in reversed(lines):
        match = re.search(r"exec total=(\d+)", line)
        if match:
            target = re.search(r"max signal=(\d+)", line)
            overall = re.search(r"overall signal=(\d+)", line)
            pc = re.search(r"coverage=(\d+)", line)
            latest = {
                "signal": int(target.group(1)) if target else None,
                "overall_signal": int(overall.group(1)) if overall else None,
                "pc_coverage": int(pc.group(1)) if pc else None,
                "exec_total": int(match.group(1)),
            }
            break
    return latest or {"signal": None, "overall_signal": None, "pc_coverage": None, "exec_total": None}


def stats_page_signals(page):
    title = page.find("title: 'signal'")
    if title < 0:
        return None, None
    start = page.rfind("arrayToDataTable([", 0, title)
    end = page.find("]), {", title)
    if start < 0 or end < 0:
        return None, None
    chart = page[start:end]
    header_end = chart.find("],")
    headers = re.findall(r"'([^']*)'", chart[:header_end])
    point_text = re.findall(
        r"\[\s*((?:[0-9.]+\s*,\s*)+[0-9.]+)\s*\]",
        chart[header_end + 2:],
    )
    points = [[float(value.strip()) for value in point.split(",")] for point in point_text]
    if not points or len(points[-1]) != len(headers) + 1:
        # A registered graph can be present before it has emitted every
        # series. In that case the manager heartbeat remains authoritative.
        return None, None
    target_idx = next((i for i, name in enumerate(headers) if name.startswith("max signal:")), None)
    overall_idx = next((i for i, name in enumerate(headers) if name.startswith("overall signal:")), None)
    last = points[-1]
    # The first chart column is the time axis, quoted as `"-"` in the
    # header, so the quoted metric headers are one column behind the rows.
    target_idx = target_idx + 1 if target_idx is not None else None
    overall_idx = overall_idx + 1 if overall_idx is not None else None
    return (int(last[target_idx]) if target_idx is not None and target_idx < len(last) else None,
            int(last[overall_idx]) if overall_idx is not None and overall_idx < len(last) else None)


def sample(config_path, manager_log, pid, run_root, expected, allowed_missing, history):
    cfg = json.loads(pathlib.Path(config_path).read_text())
    now = time.time()
    row = {"time": now, "run_id": cfg.get("name"), "alerts": []}
    info = proc_info(pid)
    row["manager_alive"] = info is not None and "syz-manager" in info[1]
    if not row["manager_alive"]:
        row["alerts"].append("manager_not_running")
    processes, children = descendants(pid) if row["manager_alive"] else ({}, [])
    qemus = [(child, processes[child][1]) for child in children if "qemu-system" in processes[child][1]]
    row["qemu_pids"] = [child for child, _ in qemus]
    expected_vms = int(cfg.get("vm", {}).get("count", 1))
    if len(qemus) != expected_vms:
        row["alerts"].append(f"qemu_count={len(qemus)} expected={expected_vms}")

    page_target, page_overall = None, None
    try:
        addr = cfg["http"]
        url = addr if addr.startswith("http") else "http://" + addr
        with urllib.request.urlopen(url.rstrip("/") + "/stats", timeout=5) as response:
            row["manager_http"] = response.status
            row["manager_stats_endpoint"] = "/stats"
            page_target, page_overall = stats_page_signals(response.read().decode(errors="replace"))
    except Exception as err:  # keep monitor alive across transient HTTP failures
        row["manager_http"] = None
        row["alerts"].append("manager_http_unavailable:" + type(err).__name__)

    stats = manager_log_stats(manager_log)
    row["signal"] = stats["signal"]
    row["overall_signal"] = stats["overall_signal"]
    row["pc_coverage"] = stats["pc_coverage"]
    row["exec_total"] = stats["exec_total"]
    row["signal_source"] = "manager_heartbeat" if row["signal"] is not None else None
    row["overall_signal_source"] = "manager_heartbeat" if row["overall_signal"] is not None else None
    if row["signal"] is None:
        row["signal"] = page_target
        if page_target is not None:
            row["signal_source"] = "stats_graph"
    if row["overall_signal"] is None:
        row["overall_signal"] = page_overall
        if page_overall is not None:
            row["overall_signal_source"] = "stats_graph"
    if row["signal"] is None and history:
        row["alerts"].append("signal_exec_stats_unavailable")
    try:
        recent = pathlib.Path(manager_log).read_text(errors="replace").splitlines()[-100:]
    except OSError:
        recent = []
    errors = [line for line in recent if any(token in line for token in
              ("failed with error", "[FATAL]", "KERNEL BUG", "Kernel panic", "QEMU monitor"))]
    row["recent_errors"] = errors[-10:]
    if errors:
        row["alerts"].append("recent_manager_or_qemu_errors")

    disk = pathlib.Path(run_root)
    try:
        row["disk_free_bytes"] = __import__("shutil").disk_usage(disk).free
        if row["disk_free_bytes"] < 10 * 1024**3:
            row["alerts"].append("disk_free_below_10GiB")
    except OSError:
        row["disk_free_bytes"] = None
    try:
        mem = {}
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            mem[key] = int(value.split()[0]) * 1024
        row["memory_available_bytes"] = mem.get("MemAvailable")
        if row["memory_available_bytes"] is not None and row["memory_available_bytes"] < 8 * 1024**3:
            row["alerts"].append("memory_available_below_8GiB")
    except (OSError, ValueError):
        row["memory_available_bytes"] = None

    module_samples = []
    key = cfg.get("sshkey")
    for child, cmdline in qemus:
        match = re.search(r"hostfwd=tcp:127\.0\.0\.1:(\d+)-:22", cmdline)
        if not match or not key:
            module_samples.append({"qemu_pid": child, "loaded_modules": None})
            row["alerts"].append("guest_module_inventory_unreachable")
            continue
        port = match.group(1)
        remote_cmd = "cat /root/modules/loaded-modules.txt 2>/dev/null; printf '\\n--FAILED--\\n'; cat /root/modules/failed-modules.txt 2>/dev/null"
        ssh = subprocess.run([
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-i", key, "-p", port, "root@127.0.0.1", remote_cmd,
        ], text=True, capture_output=True, timeout=8)
        if ssh.returncode:
            module_samples.append({"qemu_pid": child, "loaded_modules": None, "ssh_error": ssh.stderr[-200:]})
            row["alerts"].append("guest_module_inventory_unreachable")
            continue
        loaded_text, _, failed_text = ssh.stdout.partition("--FAILED--")
        loaded = sorted(set(loaded_text.split()))
        failed = sorted(set(failed_text.split()))
        rowmod = {"qemu_pid": child, "loaded_modules": loaded, "failed_modules": failed,
                  "loaded_sha256": hashlib.sha256("\n".join(loaded).encode()).hexdigest()}
        module_samples.append(rowmod)
        mismatch = sorted((set(expected) - set(allowed_missing)) - set(loaded))
        if mismatch:
            row["alerts"].append("expected_modules_not_loaded:" + ",".join(mismatch))
        unexpected_failures = sorted(set(failed) - set(allowed_missing))
        if unexpected_failures:
            row["alerts"].append("guest_module_load_failures:" + ",".join(unexpected_failures))
    row["guest_modules"] = module_samples

    if history and row["signal"] is not None:
        baseline = next((s for s in history if s.get("time", now) <= now - 3600 and s.get("signal") is not None), None)
        if baseline and row["signal"] == baseline["signal"]:
            row["alerts"].append("signal_plateau_60m_user_decides_stop")
        for old in history:
            if now - old["time"] <= 3600 and old.get("guest_modules") and module_samples:
                old_hash = old["guest_modules"][0].get("loaded_sha256")
                new_hash = module_samples[0].get("loaded_sha256")
                if old_hash and new_hash and old_hash != new_hash:
                    row["alerts"].append("loaded_module_set_changed")
                break
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=pathlib.Path, required=True)
    parser.add_argument("--manager-log", type=pathlib.Path, required=True)
    parser.add_argument("--pid-file", type=pathlib.Path, required=True)
    parser.add_argument("--run-root", type=pathlib.Path, required=True)
    parser.add_argument("--expected-modules", type=pathlib.Path, required=True)
    parser.add_argument("--allowed-missing", action="append", default=[])
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--interval", type=int, default=300)
    parser.add_argument("--max-samples", type=int, default=0)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text())
    module_data = json.loads(args.expected_modules.read_text())
    expected = [row["module"] for row in module_data.get("modules", [])]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    history = []
    samples = 0
    with args.output.open("a") as stream:
        while True:
            try:
                pid = int(args.pid_file.read_text().strip())
            except (OSError, ValueError):
                pid = 0
            row = sample(args.config, args.manager_log, pid, args.run_root, expected, args.allowed_missing, history)
            history.append(row)
            stream.write(json.dumps(row) + "\n")
            stream.flush()
            samples += 1
            if args.max_samples and samples >= args.max_samples:
                break
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
