import hashlib
import json

import pytest

from vm.projection_selection import selection
from vm.zip64_pilot import MIB, verify_archive


def test_projection_matches_independent_full_read(tmp_path):
    # Two fragments share a page, one crosses an edge, one is all zeros.
    image = bytearray(5 * MIB + 7)
    ranges = []
    for i, (offset, data) in enumerate(((MIB - 1, b"cross"), (MIB + 12, b"x"),
                                        (3 * MIB, bytes(512)), (5 * MIB, b"trailer"))):
        name = f"part-{i:03}.bin"
        (tmp_path / name).write_bytes(data)
        image[offset:offset+len(data)] = data
        part = dict(name=name, offset=offset, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        ranges.append(dict(index=i if i < 3 else None, offset=offset, length=len(data), parts=[part]))
    plan = dict(size_bytes=len(image), ranges=ranges[::-1], indices=[2, 0, 3, 1], out_of_scope=[3])
    path = tmp_path / "projection-plan.json"
    path.write_text(json.dumps(plan))
    archive = tmp_path / "fixture"
    archive.write_bytes(image)
    with archive.open("rb") as stream:
        digest, proof = verify_archive(stream, None, record=True)
    expected = dict(archive_sha256=digest, sparse_pin=proof["sparse_pin"],
                    sample_indices=[2, 0, 1], batch_sizes=[3])
    assert selection(tmp_path) == expected
    ranges[1]["offset"] -= 1
    path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="part"):
        selection(tmp_path)
    ranges[1]["offset"] += 1
    path.write_text(json.dumps(plan))
    (tmp_path / "part-001.bin").write_bytes(b"y")
    with pytest.raises(ValueError, match="changed"):
        selection(tmp_path)
