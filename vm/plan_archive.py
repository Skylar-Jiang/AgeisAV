"""Create disjoint zip64_pilot selections without decrypting or reading members."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import zipfile

from .zip64_pilot import MAX_BATCHES, MAX_MEMBER, MIB, READ_BUDGET, archive_unchanged, inspect_archive


def partition(entries):
    groups, excluded = [], {}
    current, total = [], 0
    for index, member in enumerate(entries):
        size = member.file_size
        if member.is_dir() or not size:
            excluded[index] = "empty_member"
        elif size > MAX_MEMBER or member.compress_size > 2 * MAX_MEMBER:
            excluded[index] = "size_limit"
        elif (stat.S_ISLNK(member.external_attr >> 16)
              or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
            excluded[index] = "unsupported_member"
        else:
            if len(current) == 32 * MAX_BATCHES or total + size > READ_BUDGET:
                groups.append(current)
                current, total = [], 0
            current.append(index)
            total += size
    if current:
        groups.append(current)
    return groups, excluded


def plan(archive, output):
    with archive.open("rb") as source:
        original = os.fstat(source.fileno())
        if not stat.S_ISREG(original.st_mode) or original.st_size > 48 * 1024 * MIB:
            raise ValueError("Expected a regular archive up to 48 GiB")
        count = inspect_archive(source)
        with zipfile.ZipFile(source) as package:
            groups, excluded = partition(package.infolist())
        source.seek(0)
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        if not archive_unchanged(source, original) or sum(map(len, groups)) + len(excluded) != count:
            raise ValueError("Archive changed or directory incomplete")
    output.mkdir(mode=0o700)
    for number, indices in enumerate(groups):
        sizes = [min(32, len(indices)-i) for i in range(0, len(indices), 32)]
        selection = dict(archive_sha256=digest, sample_indices=indices, batch_sizes=sizes)
        (output/f"selection-{number:04}.json").write_bytes(json.dumps(selection).encode())
    summary = dict(entries=count, planned=count-len(excluded), selections=len(groups),
                   exclusions=Counter(excluded.values()))
    (output/"plan.json").write_bytes(json.dumps(dict(summary, archive_sha256=digest, excluded=excluded)).encode())
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(plan(args.archive, args.output)))
