"""Check paired detections on inert headers and marker lists, without executing files."""
import json
from pathlib import Path

import pytest

from aegisav import static_sigma
from aegisav.course_profiles import yara_dirs
from aegisav.yara_engine import load_yara_engine
from experiments.build_archive2025_sigma import R16_NAMES
from test_archive2025_candidates import inert


ROOT = Path(__file__).resolve().parents[2] / "rules"
SCRIPTS = {"Archive_Feature_TokenBillingWebhook", "Archive_Feature_VbaAutoRemoteThread"}


@pytest.fixture(scope="module")
def paired():
    base = ROOT / "yara/archive2025_candidates"
    engine = load_yara_engine(base, base / "metadata.json")
    sigma = static_sigma.load_assets(ROOT / "sigma/archive2025_static")
    meta = json.loads((base / "metadata.json").read_bytes())
    reviewed = {r["rule_id"] for r in meta if "/r16-static-review" in r["source"]}
    assert reviewed == R16_NAMES and len(reviewed) == 11
    for name in reviewed:
        item = engine.metadata[name]
        assert item["reference_label"] == "unknown"
        assert not item["enabled_by_default"]
        assert not item["automatic_malware_verdict_allowed"]
    return engine, sigma


def check(paired, data, expected):
    engine, assets = paired
    result = engine.scan(data)
    assert result["status"] in ("matched", "no_match")
    assert {e["rule_id"] for e in result["evidence"]} & R16_NAMES == expected
    sigma = static_sigma.analyze(data, assets)
    assert {e["feature_set"] for e in sigma["matches"]} & R16_NAMES == expected


@pytest.fixture(scope="module")
def combined(paired):
    root = ROOT / "yara"
    dirs = yara_dirs(root, "archive2025_candidates")
    return load_yara_engine(root, root / "metadata.json", extra_dirs=dirs), paired[1]


@pytest.mark.parametrize("name", sorted(R16_NAMES - SCRIPTS))
def test_combined_profile_keeps_pe_bounds_independent(combined, name):
    # YARA-X may share identical literals with size-limited script rules.
    # Keep the case-insensitive BCDEdit spelling distinct from scripts.yar.
    patterns = combined[1][1][name]["patterns"]
    markers = [p["value"].lower() for p in patterns.values()]
    data = inert((True, markers, []))
    for limit in (128 * 1024, 1024 * 1024):
        for size in (limit - 1, limit, limit + 1):
            check(combined, data.ljust(size), {name})


@pytest.mark.parametrize("name", sorted(R16_NAMES))
@pytest.mark.parametrize("wide", [False, True])
def test_required_literals_and_format_guards(paired, name, wide):
    parts = paired[1][1][name]["patterns"]
    assert len(parts) >= 7
    encoding = "utf-16le" if wide else "ascii"
    header = inert((wide, [], []))
    prefix = b" " * 256 if name in SCRIPTS else header

    def body(skip=None):
        return "\nINERT\n".join(v["value"].swapcase() for k, v in parts.items()
                                if k != skip).encode(encoding)

    check(paired, prefix + body(), {name})
    for key in parts:
        check(paired, prefix + body(key), set())
    if name in SCRIPTS:
        check(paired, header + body(), set())
        check(paired, b"%PDF-1.7\n" + prefix + body(), set())
        check(paired, (prefix + body()).ljust(128 * 1024 + 1), set())
    else:
        check(paired, b"MZ" + b"\0" * 300 + body(), set())
        # YARA-X can carry the script size limit into subsequent PE rules.
        check(paired, (prefix + body()).ljust(128 * 1024 + 1), {name})
        check(paired, (prefix + body()).ljust(1024 * 1024 + 1), {name})


@pytest.mark.parametrize("markers", [
    ["CreateProcessA", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
     "GetThreadContext", "SetThreadContext", "ResumeThread", "IsDebuggerPresent"],
    ["Login Data", "Web Data", "Local State", "CryptUnprotectData", "password_value",
     "Chrome\\user data", "Mozilla\\Firefox", "Local Storage\\leveldb", "key4.db"],
    ["KeyDown", "SetWindowsHookEx", "CopyFromScreen", "SmtpClient", "NetworkCredential",
     "Attachment", "MailMessage", "System.Net.Mail"],
    ["schtasks", "/sc onlogon", "/TN ", "DownloadFile", "DownloadString",
     "ProcessStartInfo", "CreateNoWindow"],
    ["Authorization", "discord.com/api/webhooks/", "users/@me", "billing/payment-sources",
     "user_id", "import ", "multipart/form-data"],
    ["Sub Auto_Open", "End Sub", "ThisDocument", "Declare PtrSafe", "#If VBA7",
     'Lib "kernel32"', "CreateProcessA"],
])
def test_common_software_and_admin_features_alone_do_not_alert(paired, markers):
    check(paired, inert((False, markers, [])), set())
    check(paired, b" " * 256 + "\n".join(markers).encode(), set())
