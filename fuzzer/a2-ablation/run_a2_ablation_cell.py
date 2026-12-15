#!/usr/bin/env python3
"""Run one smoke-approved A2 cell with a fresh workdir and 5-minute monitor."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time


def sha256(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    path = pathlib.Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2) + "\n")
    tmp.replace(path)


def latest_exec(log_path):
    try:
        lines = pathlib.Path(log_path).read_text(errors="replace").splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        match = re.search(r"exec total=(\d+)", line)
        if match:
            stamp = re.match(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)", line)
            return {"line": line, "exec_total": int(match.group(1)),
                    "timestamp": stamp.group(1) if stamp else None}
    return None


def corpus_enabled(log_path, configured):
    try:
        text = pathlib.Path(log_path).read_text(errors="replace")
    except OSError:
        return None, None
    if "target corpus:" not in text:
        return None, None
    disabled = re.findall(r"(\d+) requested calls disabled by feature check", text)
    enabled = configured - int(disabled[-1]) if disabled else configured
    return enabled, int(disabled[-1]) if disabled else 0


def stop_process(proc, sig=signal.SIGINT, wait_seconds=60):
    if proc and proc.poll() is None:
        try:
            proc.send_signal(sig)
            proc.wait(timeout=wait_seconds)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def sample_host_metrics(path):
    result = subprocess.run([sys.executable, "/root/eager-r3/scripts/module_target_host_metrics.py"],
                            capture_output=True, text=True, timeout=20)
    record = {"time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    if result.returncode == 0:
        try:
            record.update(json.loads(result.stdout))
        except json.JSONDecodeError:
            record["error"] = "invalid host-metrics JSON"
    else:
        record["error"] = result.stderr[-500:]
    with pathlib.Path(path).open("a") as stream:
        stream.write(json.dumps(record) + "\n")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=pathlib.Path, required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--run-root", type=pathlib.Path, required=True)
    p.add_argument("--expected-modules", type=pathlib.Path, required=True)
    p.add_argument("--description-file", type=pathlib.Path, required=True)
    p.add_argument("--monitor-script", type=pathlib.Path, default=pathlib.Path("/root/eager-r3/scripts/monitor_module_target_manager.py"))
    p.add_argument("--expected-enabled-calls", type=int, required=True)
    p.add_argument("--allowed-missing", action="append", default=[])
    p.add_argument("--run-seconds", type=int, default=86400)
    p.add_argument("--startup-timeout-seconds", type=int, default=600)
    p.add_argument("--monitor-interval-seconds", type=int, default=300)
    a = p.parse_args()

    config = json.loads(a.config.read_text())
    workdir = pathlib.Path(config["workdir"])
    manager = pathlib.Path(config["syzkaller"]) / "bin" / "syz-manager"
    if a.run_root.exists() or workdir.exists():
        raise SystemExit("refusing existing run root/workdir; fresh workdir required")
    for required in (manager, a.expected_modules, a.description_file, a.monitor_script):
        if not required.is_file():
            raise SystemExit(f"required file missing: {required}")
    if not config.get("target_corpus_calls"):
        raise SystemExit("target_corpus_calls is empty")

    a.run_root.mkdir(parents=True)
    log = a.run_root / "manager.log"
    pidfile = a.run_root / "manager.pid"
    monitor_path = a.run_root / "monitor-v1.jsonl"
    monitor_log = a.run_root / "monitor-v1.log"
    host_metrics_path = a.run_root / "host-metrics.jsonl"
    start_path = a.run_root / "start.json"
    end_path = a.run_root / "end.json"
    config_hash = sha256(a.config)
    description_hash = sha256(a.description_file)
    manager_hash = sha256(manager)
    module_manifest_hash = sha256(a.expected_modules)
    initial = {
        "version": a.version, "tool": "A2", "status": "starting",
        "host": os.uname().nodename, "config": str(a.config), "config_sha256": config_hash,
        "description_file": str(a.description_file), "description_sha256": description_hash,
        "manager_binary": str(manager), "manager_binary_sha256": manager_hash,
        "expected_module_manifest": str(a.expected_modules), "module_manifest_sha256": module_manifest_hash,
        "fresh_workdir": True, "workdir": str(workdir), "target_calls_configured": len(config["target_corpus_calls"]),
        "expected_target_calls_enabled": a.expected_enabled_calls, "run_seconds": a.run_seconds,
        "monitor_interval_seconds": a.monitor_interval_seconds,
        "launch_time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    write_json(start_path, initial)
    sample_host_metrics(host_metrics_path)

    manager_log = log.open("w")
    manager_proc = subprocess.Popen([str(manager), "-config", str(a.config)], cwd=manager.parent.parent,
                                    stdout=manager_log, stderr=subprocess.STDOUT, start_new_session=True)
    pidfile.write_text(str(manager_proc.pid) + "\n")
    monitor_args = [sys.executable, str(a.monitor_script), "--config", str(a.config),
                    "--manager-log", str(log), "--pid-file", str(pidfile),
                    "--run-root", str(a.run_root), "--expected-modules", str(a.expected_modules),
                    "--output", str(monitor_path), "--interval", str(a.monitor_interval_seconds)]
    for missing in a.allowed_missing:
        monitor_args += ["--allowed-missing", missing]
    monitor_log_file = monitor_log.open("w")
    monitor_proc = subprocess.Popen(monitor_args, stdout=monitor_log_file, stderr=subprocess.STDOUT,
                                    start_new_session=True)

    preflight_deadline = time.time() + a.startup_timeout_seconds
    enabled = disabled = None
    while time.time() < preflight_deadline:
        enabled, disabled = corpus_enabled(log, len(config["target_corpus_calls"]))
        if enabled is not None:
            break
        if manager_proc.poll() is not None:
            break
        time.sleep(2)
    if enabled is None or enabled != a.expected_enabled_calls:
        reason = "target call feature-check did not complete" if enabled is None else f"enabled target calls {enabled}; expected {a.expected_enabled_calls}"
        stop_process(manager_proc)
        stop_process(monitor_proc)
        manager_log.close(); monitor_log_file.close()
        end_path.write_text(json.dumps({"status":"preflight_failed","reason":reason,"enabled":enabled,"disabled":disabled},indent=2)+"\n")
        raise SystemExit(reason)

    first_exec_deadline = time.time() + a.startup_timeout_seconds
    heartbeat = latest_exec(log)
    while (not heartbeat or heartbeat["exec_total"] <= 0) and time.time() < first_exec_deadline:
        if manager_proc.poll() is not None:
            break
        time.sleep(2)
        heartbeat = latest_exec(log)
    if not heartbeat or heartbeat["exec_total"] <= 0:
        stop_process(manager_proc); stop_process(monitor_proc)
        manager_log.close(); monitor_log_file.close()
        end_path.write_text(json.dumps({"status":"no_exec_heartbeat","last_heartbeat":heartbeat},indent=2)+"\n")
        raise SystemExit("manager started but no positive exec heartbeat")

    fuzz_start = datetime.datetime.now(datetime.timezone.utc)
    deadline = time.time() + a.run_seconds
    initial.update({"status":"running","manager_pid":manager_proc.pid,"monitor_pid":monitor_proc.pid,
                    "target_calls_enabled":enabled,"target_calls_disabled":disabled,
                    "first_exec_heartbeat":heartbeat,"fuzz_start_utc":fuzz_start.isoformat(),
                    "scheduled_stop_utc":(fuzz_start+datetime.timedelta(seconds=a.run_seconds)).isoformat(),
                    "scheduled_stop_epoch":deadline})
    write_json(start_path, initial)
    last_state = 0
    last_host_sample = time.time()
    reason = "completed_24h"
    while time.time() < deadline:
        if manager_proc.poll() is not None:
            reason = "manager_exited_early"
            break
        if monitor_proc.poll() is not None:
            reason = "monitor_exited_early"
            break
        if time.time() - last_host_sample >= a.monitor_interval_seconds:
            sample_host_metrics(host_metrics_path)
            last_host_sample = time.time()
        if time.time() - last_state >= 60:
            write_json(a.run_root / "supervisor-state.json", {
                "time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "manager_alive": manager_proc.poll() is None,
                "monitor_alive": monitor_proc.poll() is None,
                "latest_exec_heartbeat": latest_exec(log),
            })
            last_state = time.time()
        time.sleep(10)

    stop_process(manager_proc)
    stop_process(monitor_proc)
    manager_log.close(); monitor_log_file.close()
    final_heartbeat = latest_exec(log)
    end_path.write_text(json.dumps({
        "status": reason,
        "ended_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "final_exec_heartbeat": final_heartbeat,
        "manager_return_code": manager_proc.returncode,
        "monitor_return_code": monitor_proc.returncode,
        "enabled_target_calls": enabled,
        "disabled_target_calls": disabled,
    },indent=2)+"\n")
    print(json.dumps({"run_root":str(a.run_root),"status":reason,"fuzz_start_utc":fuzz_start.isoformat(),
                      "scheduled_stop_utc":initial["scheduled_stop_utc"],"final_exec_heartbeat":final_heartbeat},indent=2))


if __name__ == "__main__":
    main()
