#!/usr/bin/env python3
"""Adapt this Syzkaller executor's old FlatBuffers calls to the installed v24 API."""
import sys
from pathlib import Path


path = Path(sys.argv[1])
source = path.read_text()
source = source.replace("flatbuffers::flatbuffers::FlatBufferBuilder",
                        "flatbuffers::FlatBufferBuilder")
replacements = {
    "FlatBufferBuilder(size - sizeof(*data), this)":
        "flatbuffers::FlatBufferBuilder(size - sizeof(*data), this)",
    "FlatBufferBuilder::buf_.make_space(consumed)":
        "flatbuffers::FlatBufferBuilder::buf_.make_space(consumed)",
    "fbb.StartVector(0, sizeof(uint64))": "fbb.StartVector<uint64>(0)",
    "fbb.StartVector(cover_size, sizeof(uint64))": "fbb.StartVector<uint64>(cover_size)",
}
for old, new in replacements.items():
    if new in source:
        continue
    if old in source:
        if source.count(old) != 1:
            raise RuntimeError(f"expected one occurrence of {old!r} in {path}")
        source = source.replace(old, new, 1)
    elif new not in source:
        raise RuntimeError(f"expected either the old or patched form of {old!r} in {path}")
path.write_text(source)
print(f"FlatBuffers v24 executor compatibility applied: {path}")
