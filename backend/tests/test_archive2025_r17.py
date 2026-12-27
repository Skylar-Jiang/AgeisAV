"""Regression checks with inert headers, no executable sections or sample material."""
import json
from pathlib import Path

import pytest

from aegisav import static_sigma
from aegisav.course_profiles import yara_dirs
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_sigma import R17_NAMES
from test_archive2025_candidates import inert


ROOT = Path(__file__).resolve().parents[2] / "rules"


@pytest.fixture(scope="module")
def profile():
    base = ROOT / "yara"
    dirs = yara_dirs(base, "archive2025_candidates")
    engine = load_yara_engine(base, base / "metadata.json", extra_dirs=dirs)
    rules, recipes = static_sigma.load_assets(ROOT / "sigma/archive2025_static")
    meta = json.loads((dirs[-1] / "metadata.json").read_bytes())
    group = [r for r in meta if "/r17-static-review" in r["source"]]
    assert {r["rule_id"] for r in group} == R17_NAMES
    for entry in group:
        assert not entry["enabled_by_default"]
        assert not entry["automatic_malware_verdict_allowed"]
        assert entry["reference_label"] == "unknown"
        assert entry["rule_kind"] == "heuristic"
    return engine, ([r for r in rules if r["x_aegisav"]["feature_set"] in R17_NAMES],
                    {n: recipes[n] for n in R17_NAMES})


def check(profile, data, expected):
    engine, assets = profile
    y = engine.scan(data)
    assert y["status"] in ("matched", "no_match")
    assert {e["rule_id"] for e in y["evidence"]} & R17_NAMES == expected
    s = static_sigma.analyze(data, assets)
    assert {e["feature_set"] for e in s["matches"]} == expected


@pytest.mark.parametrize("name", sorted(R17_NAMES))
def test_combined_profile_literal_and_header_guards(profile, name):
    patterns = profile[1][1][name]["patterns"]
    assert len(patterns) >= 8
    elf = name.startswith("Archive_Feature_Elf")
    for wide in (False, True):
        header = b"\x7fELF" + bytes(256) if elf else inert((wide, [], []))
        encoding = "utf-16le" if wide else "ascii"

        def markers(exclude=None):
            return "\nINERT\n".join(p["value"].swapcase() for key, p in patterns.items()
                                    if key != exclude).encode(encoding)

        data = header + markers()
        check(profile, data, {name})
        check(profile, data.ljust(1024 * 1024 + 1), {name})
        check(profile, b"\0" + data[1:], set())
        for key in patterns:
            check(profile, header + markers(key), set())


@pytest.mark.parametrize("markers", [
    ["GetThreadContext", "SetThreadContext", "ResumeThread", "VirtualAllocEx",
     "ReadProcessMemory", "WriteProcessMemory", "CreateRemoteThread", "CreateProcessA"],
    ["Login Data", "password_value", "CredEnumerate", "CryptUnprotectData", "FROM logins",
     "key4.db", "PK11SDR_Decrypt", "autofill", "Local State", "VaultGetItem"],
    ["CopyFromScreen", "GetAsyncKeyState", "GetForegroundWindow", "SetWindowsHookEx",
     "UploadFile", "WebClient", "FileUpload", "GetClipboardData"],
    ["SmtpClient", "smtp.gmail.com", "MailMessage", "NetworkCredential", "Attachment"],
    ["/bin/busybox", "/etc/rc.local", "/proc/net/tcp", "busybox wget", "wget http",
     "/dev/watchdog", "/dev/misc/watchdog", "curl -", "/bin/sh", "killall"],
])
def test_common_maintenance_and_application_strings(profile, markers):
    check(profile, inert((True, markers, [])), set())
    check(profile, b"\x7fELF" + bytes(256) + "\n".join(markers).encode(), set())
