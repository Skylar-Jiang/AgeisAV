"""Check a course deployment before a formal run. Reads no archive and changes nothing."""
import ctypes
import json
import os
from pathlib import Path
import sys

PROFILE = "archive2025_candidates"
EXPECTED = {"yara": 600, "sigma": 287}
PROBE = b"AegisAV preflight control\n"


def main():
    results = []

    def check(name, action):
        try:
            detail = action()
            results.append((name, True, detail))
        except Exception as exc:
            results.append((name, False, f"{type(exc).__name__}: {exc}"))

    def packages():
        from importlib.metadata import version
        names = ("yara-x", "PyYAML", "pefile", "ppdeep", "tlsh-python", "lightgbm", "numpy", "scikit-learn", "signify")
        return {name: version(name) for name in names}

    def interpreter():
        if sys.version_info < (3, 11):
            raise RuntimeError("Python 3.11 or newer required")
        return sys.version.split()[0]

    def same_entry():
        here = Path(__file__).with_name("scan.py").read_bytes()
        for path in map(Path, sys.argv[1:]):
            if path.read_bytes() != here:
                raise RuntimeError(f"{path} differs from the checked scan.py")
        return f"{len(sys.argv) - 1} other copies match"

    scanner = None

    def build():
        nonlocal scanner
        if os.environ.get("AEGISAV_RULE_PROFILE") != PROFILE:
            raise RuntimeError(f"Set AEGISAV_RULE_PROFILE={PROFILE}")
        from aegisav.course_scanner import build_course_scanner
        scanner = build_course_scanner()
        yara = len(scanner.yara_engine.metadata)
        sigma = len(scanner.sigma.rules)
        if {"yara": yara, "sigma": sigma} != EXPECTED:
            raise RuntimeError(f"Rule counts {yara}/{sigma}, expected {EXPECTED}")
        return {"yara": yara, "sigma": sigma, "sigma_limit": scanner.sigma.limit}

    def clamav():
        if not scanner.clamav_engine.probe():
            raise RuntimeError(scanner.clamav_engine.health_reason)
        return f"{scanner.clamav_engine.engine_version} database {scanner.clamav_engine.artifact_version}"

    def model():
        if scanner.ml_engine is None or not scanner.ml_engine.probe():
            raise RuntimeError(getattr(scanner.ml_engine, "health_reason", "AEGISAV_MODEL_DIR is not set"))
        return scanner.ml_engine.artifact_version

    def engines():
        report = scanner.scan(PROBE)
        incomplete = report["scan_coverage"]["incomplete_engines"]
        if incomplete:
            raise RuntimeError({name: [report["engines"][name]["status"], report["engines"][name].get("reason")]
                                for name in incomplete})
        return {name: item["status"] for name, item in report["engines"].items()}

    check("python", interpreter)
    check("scan.py copies", same_entry)
    check("libarchive", lambda: ctypes.CDLL("libarchive.so.13") and "libarchive.so.13")
    check("packages", packages)
    check("rules", build)
    if scanner is not None:
        check("clamav", clamav)
        check("model", model)
        check("all engines", engines)
    for name, passed, detail in results:
        print(("PASS " if passed else "FAIL ") + name + ": " + json.dumps(detail, ensure_ascii=True, default=str))
    ready = len(results) == 8 and all(passed for _, passed, _ in results)
    print("READY" if ready else "NOT READY")
    return 0 if ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
