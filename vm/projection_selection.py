"""Create a trusted pilot selection while hashing host-side encrypted ZIP fragments."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from .zip64_pilot import MAX_BATCHES, MIB


def selection(folder):
    plan = json.loads((folder / "projection-plan.json").read_bytes())
    size = plan["size_bytes"]
    indices = [i for i in plan["indices"] if i not in plan["out_of_scope"]]
    if not 0 < size <= 48 * 1024 * MIB or not 0 < len(indices) <= MAX_BATCHES * 32:
        raise ValueError("Projection size or selection outside pilot limits")
    if len(set(indices)) != len(indices) or sorted(indices) != sorted(
            r["index"] for r in plan["ranges"] if r["index"] is not None):
        raise ValueError("Inconsistent projection indices")

    # Materialize touched pages only, including pieces split across page boundaries.
    pages = {}
    end = 0
    for region in sorted(plan["ranges"], key=lambda r: r["offset"]):
        pos = region["offset"]
        if not end <= pos < size or not 0 < region["length"] <= size - pos:
            raise ValueError("Overlapping or invalid projection region")
        end = pos + region["length"]
        for part in region["parts"]:
            name = part["name"]
            if (not re.fullmatch(r"part-[0-9]+\.bin", name) or part["offset"] != pos
                    or not 0 < part["bytes"] <= min(MIB, end-pos)):
                raise ValueError("Invalid projection part")
            path = folder / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("Expected a regular projection part")
            with path.open("rb") as stream:
                data = stream.read(MIB + 1)
            if len(data) != part["bytes"] or hashlib.sha256(data).hexdigest() != part["sha256"]:
                raise ValueError("Projection part changed")
            while data:
                start = pos // MIB * MIB
                if start not in pages:
                    if len(pages) >= 256:
                        raise ValueError("Projection exceeds page budget")
                    pages[start] = bytearray(min(MIB, size-start))
                offset = pos - start
                count = min(MIB-offset, len(data))
                pages[start][offset:offset+count] = data[:count]
                data = data[count:]
                pos += count
        if pos != end:
            raise ValueError("Incomplete projection region")

    full = hashlib.sha256()
    proof = hashlib.sha256(b"AegisAV-sparse-v1\0" + struct.pack("<Q", size))
    zeros = bytes(MIB)
    for start in range(0, size, MIB):
        empty = zeros[:size-start]
        block = pages.get(start, empty)
        full.update(block)
        if block is not empty and block != empty:
            proof.update(struct.pack("<Q", start) + hashlib.sha256(block).digest())
    proof.update(full.digest())
    return dict(archive_sha256=full.hexdigest(), sparse_pin=proof.hexdigest(),
                sample_indices=indices, batch_sizes=[min(32, len(indices)-i) for i in range(0, len(indices), 32)])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = selection(args.folder)
    with args.output.open("x", encoding="utf8") as target:
        json.dump(result, target)
