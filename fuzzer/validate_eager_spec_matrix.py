#!/usr/bin/env python3
"""Compile each generated EAGER module model without injecting fallback calls."""
import argparse
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def atomic_json(path, value):
    path = Path(path)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(value, indent=2) + "\n")
    os.replace(temp, path)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--index", type=Path, required=True)
    p.add_argument("--validator", type=Path, required=True)
    p.add_argument("--syzkaller", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--arch", default="arm64")
    a = p.parse_args()

    index = json.loads(a.index.read_text())
    a.output_dir.mkdir(parents=True, exist_ok=True)
    records = []
    for row in index["models"]:
        model = Path(row["model"]) if row.get("model") else None
        if not model or not model.is_file():
            records.append({"version": row["version"], "module": row["module"],
                            "status": "no_model", "model_usable": False,
                            "model_usable_before_compile": row.get("model_usable", False)})
            continue
        log = a.output_dir / f"{row['version']}-{row['module']}.log"
        command = [str(a.validator), "-syzkaller", str(a.syzkaller),
                   "-spec", str(model), "-arch", a.arch]
        start = time.monotonic()
        run = subprocess.run(command, text=True, capture_output=True, check=False)
        elapsed = round(time.monotonic() - start, 3)
        log.write_text(run.stdout + run.stderr)
        success = run.returncode == 0
        records.append({
            "version": row["version"], "module": row["module"],
            "status": "compiled" if success else "compile_error",
            "model_usable": bool(success and row.get("model_usable")),
            "model_usable_before_compile": row.get("model_usable", False),
            "model": str(model), "model_sha256": digest(model),
            "return_code": run.returncode, "elapsed_seconds": elapsed,
            "command": command, "log": str(log), "log_sha256": digest(log),
        })
        print(json.dumps(records[-1]), flush=True)

    output = {
        "schema": "eager-r3-model-compile-validation-v1",
        "formal_measurement": False,
        "models_index": str(a.index), "models_index_sha256": digest(a.index),
        "validator": str(a.validator), "validator_sha256": digest(a.validator),
        "syzkaller": str(a.syzkaller), "arch": a.arch,
        "records": records,
        "compiled_count": sum(r["status"] == "compiled" for r in records),
        "usable_compiled_count": sum(r["model_usable"] for r in records),
    }
    output_path = a.output_dir / "compile-validation.json"
    atomic_json(output_path, output)
    print(json.dumps({"records": len(records),
                      "compiled": output["compiled_count"],
                      "usable_compiled": output["usable_compiled_count"],
                      "output": str(output_path)}, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
