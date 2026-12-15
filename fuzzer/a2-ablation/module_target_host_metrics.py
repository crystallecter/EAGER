#!/usr/bin/env python3
"""Emit a short host CPU/process/memory/disk sample for the live campaign."""
import json
import pathlib
import shutil
import time

def cpu_totals():
    fields = list(map(int, pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:]))
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    return sum(fields), idle

before = cpu_totals()
time.sleep(2)
after = cpu_totals()
total_delta = after[0] - before[0]
idle_delta = after[1] - before[1]
mem = {}
for line in pathlib.Path('/proc/meminfo').read_text().splitlines():
    key, value = line.split(':', 1)
    mem[key] = int(value.split()[0])
counts = {'manager': 0, 'qemu': 0, 'monitor': 0}
for proc in pathlib.Path('/proc').iterdir():
    if not proc.name.isdigit():
        continue
    try:
        comm = (proc / 'comm').read_text().strip()
        cmd = (proc / 'cmdline').read_bytes().replace(bytes([0]), b' ').decode(errors='ignore')
    except OSError:
        continue
    counts['manager'] += comm == 'syz-manager'
    counts['qemu'] += 'qemu-system-aarch64' in cmd
    counts['monitor'] += 'monitor_module_target_manager.py' in cmd
usage = 100 * (total_delta - idle_delta) / total_delta if total_delta else None
print(json.dumps({
    'cpu_busy_percent_2s': round(usage, 1) if usage is not None else None,
    'managers': counts['manager'], 'qemus': counts['qemu'], 'monitors': counts['monitor'],
    'mem_available_gib': round(mem.get('MemAvailable', 0) / 1024 / 1024, 1),
    'disk_free_gib': round(shutil.disk_usage('/root/eager-r3/results').free / 1024**3, 1),
}))
