#!/usr/bin/env python3
"""Inventory .ko artifacts listed by a configured Kbuild modules.order."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def module_info(path):
    result = subprocess.run(["readelf", "-p", ".modinfo", str(path)],
                            text=True, errors="replace", capture_output=True,
                            check=True)
    info = {}
    for line in result.stdout.splitlines():
        match = re.match(r"\s*\[\s*[0-9a-f]+\]\s+([^=]+)=(.*)", line)
        if match:
            info.setdefault(match[1], []).append(match[2])
    symbols = subprocess.run(["readelf", "-sW", str(path)], text=True,
                             errors="replace", capture_output=True,
                             check=True).stdout
    undefined = sorted(set(re.findall(r"\bUND\s+(\S+)\s*$", symbols, re.M)))
    return info, undefined


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--modules-order", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    order = [line.strip() for line in args.modules_order.read_text().splitlines()
             if line.strip()]
    modules, missing = [], []
    for entry in order:
        artifact = entry[:-2] + ".ko" if entry.endswith(".o") else entry
        path = args.build_dir / artifact
        if not path.is_file():
            missing.append(artifact)
            continue
        info, undefined = module_info(path)
        modules.append({"file": path.name, "relative_path": artifact,
                        "path": str(path), "size": path.stat().st_size,
                        "sha256": sha256(path), "modinfo": info,
                        "undefined_symbols": undefined})

    commit = subprocess.run(["git", "-C", str(args.source_root), "rev-parse", "HEAD"],
                            text=True, capture_output=True, check=False).stdout.strip()
    result = {
        "build_dir": str(args.build_dir),
        "modules_order": str(args.modules_order),
        "modules_order_entry_count": len(order),
        "module_artifact_count": len(modules),
        "missing_artifact_paths": missing,
        "source_commit": commit or None,
        "modules": modules,
        "eligibility_status": "not audited; inventory is build provenance, not interface discovery",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"module_artifact_count": len(modules),
                      "modules_order_entry_count": len(order),
                      "missing_artifacts": len(missing),
                      "inventory": str(args.output)}))


if __name__ == "__main__":
    main()
