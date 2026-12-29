"""Run the verified six-engine course queue inside the offline Linux guest."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from evidence import Detailed
from reports import ENGINES, audit, read, require, utc, verify

ORDER = ("Malware2023", "Malware2024", "Malware2025_1", "Malware2025_2")
HERE = Path(__file__).resolve().parent


def isolation():
    proof = subprocess.check_output(["/usr/local/bin/aegisav-isolation-check"], text=True)
    require(proof.startswith("AEGISAV_ISOLATION PASS "), "Isolation check failed")


def profile_id(profile):
    return hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()


def validate_profile(profile, control):
    ref = control["scan_profile"]
    require(control["state"] == "finished" and control["archive_walk_completed"]
            and control["profile_id"] == profile_id(ref), "Invalid control profile")
    require(profile == dict(ref, scan_workers=4) and profile["rule_profile"] == "archive2025_candidates"
            and set(profile["engines"]) == set(ENGINES), "Expected control profile with four workers")


def validate_manifest(entries):
    require([entry["archive"] for entry in entries] == list(ORDER), "Expected four archives in course order")
    for entry in entries:
        require(re.fullmatch("[a-f0-9]{64}", entry["sha256"]) and entry["bytes"] > 0,
                "Missing archive size or SHA-256")


def source_file(entry):
    media = Path(entry["mount"])
    require(media.is_absolute() and media.resolve() == media, "Use an absolute mount point")
    source = media / (entry["archive"] + ".zip")
    options = subprocess.check_output(["findmnt", "--mountpoint", str(media), "-no", "OPTIONS"], text=True)
    require({"ro", "nodev", "nosuid", "noexec"} <= set(options.strip().split(",")), "Unsafe mount options")
    require(not source.is_symlink() and source.is_file() and source.stat().st_size == entry["bytes"],
            "Unexpected archive")
    return source


def run_one(source, out, password_file, digest, control):
    import scan

    class CourseBatch(Detailed, scan.Batch):
        def freeze_profile(self):
            super().freeze_profile()
            validate_profile(self.profile_record, control)

    # Retain scan.py's source verification, worker pool, budgets and original writer.
    previous, argv = scan.Batch, sys.argv
    try:
        scan.Batch = CourseBatch
        sys.argv = [scan.__file__, str(source), str(out), str(password_file), digest]
        require(scan.main() == 0, "Course scanner did not finish")
    finally:
        scan.Batch, sys.argv = previous, argv
    isolation()
    audit(out)


def run_queue(work):
    entries = read(work / "archives.json")
    validate_manifest(entries)
    control = read(work / "control-status.json")
    results = work / "results"
    for entry in entries:
        name = entry["archive"]
        folder = results / name
        isolation()
        if not folder.exists():
            require(shutil.disk_usage(results).free > 2 * 1024**3, "Low report storage")
            source = source_file(entry)
            print(utc(), "START", name, flush=True)
            run_one(source, folder, work / "archive-password", entry["sha256"], control)
        # Never skip a partial run or mix signatures, code, databases or models.
        receipt = verify(folder)
        state = read(folder / "status.json")
        require(state["archive"] == name + ".zip" and state["archive_sha256"] == entry["sha256"]
                and state["verified_archive_bytes"] == entry["bytes"], "Archive identity changed")
        require(profile_id(state["scan_profile"]) == receipt["profile"], "Invalid scan profile")
        validate_profile(state["scan_profile"], control)
        print(utc(), "VERIFIED", name, receipt["rows"], "rows", flush=True)


if __name__ == "__main__":
    require(sys.platform == "linux" and os.getuid() != 0, "Run as an unprivileged guest user")
    isolation()
    work = Path.cwd()
    subprocess.run([sys.executable, "-B", str(HERE / "preflight.py"), str(work / "scan.py")], check=True)
    run_queue(work)
