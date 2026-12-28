"""Course batch and archive reports. Keep the interactive scanner policy separate."""
import copy
import hashlib
import json
import os
import sys
import time
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from threading import Lock

from .course_hashes import HashDatabase, hash_scan
from .pe import validate_pe
from .file_features import inspect_file, FEATURE_VERSION
from .archive_view import inspect_archive
from .pdf_static_views import normalize as normalize_pdf

# Installed package versions cannot change inside a running process.
FUZZY_VERSION = f"tlsh-python/{version('tlsh-python')} ppdeep/{version('ppdeep')}"
CACHEABLE = {"matched", "no_match", "not_applicable"}
SCAN_POLICY_VERSION = "all-readable-bytes-v4"


def build_course_scanner():
    from .runtime import ROOT, build_scanner
    from .yara_engine import YARA_VERSION, load_yara_engine
    from .yara_scope import ScopedYara

    runtime = build_scanner()
    yara = runtime.yara_engine
    profile = os.environ.get("AEGISAV_RULE_PROFILE", "public")
    all_formats = profile in ("multiformat", "archive2025_candidates")
    sigma = None
    # Keep the handoff's generic candidates separate from the multiformat pack.
    if os.environ.get("AEGISAV_ENABLE_GENERIC_YARA") == "1":
        if all_formats:
            raise ValueError("Generic candidates conflict with the selected all-format profile")
        folder = ROOT / "rules" / "yara_generic_candidates"
        generic = load_yara_engine(folder, folder / "metadata.json")
        yara = ScopedYara(yara, generic, generic_state="compiled_candidate", engine_version=YARA_VERSION)
    elif not all_formats:
        yara = ScopedYara(yara, engine_version=YARA_VERSION)
    elif profile == "archive2025_candidates":
        from .course_static_sigma import CourseSigma
        sigma = CourseSigma()
    ml, ssdeep = runtime.ml_engine, runtime.ssdeep_backend
    if sys.platform == "linux":
        # Preloaded servers avoid a Python and model start for every member.
        from .course_forkserver import CourseML, CourseSSDeep
        ml = CourseML(ml.root, ml.profile, ml.python_executable, ml.timeout_seconds) if ml is not None else None
        ssdeep = CourseSSDeep(ssdeep) if ssdeep is not None else None
    return StaticScanner(runtime.database, yara, runtime.clamav_engine, cache_capacity=0,
                         ml_engine=ml, ssdeep_backend=ssdeep, sigma=sigma)


# Team-written rules that only the opt-in profiles load. Upstream-derived candidates stay out.
CANDIDATE_ORIGINS = {"feedback_candidate", "project_authored_reviewed_candidate", "report_candidate"}


def review_flags(engines):
    """Classify before evidence is truncated. A paired rule counts once per file."""
    def features(name):
        return [e for e in engines.get(name, {}).get("evidence", [])
                if isinstance(e, dict) and not e.get("informational")
                and e.get("rule_kind") not in {"analysis_helper", "companion_artifact",
                                               "teaching_artifact", "exact_identity"}]

    yara = features("yara_x")
    sigma = features("sigma_static")
    return {"yara_feature": bool(yara), "sigma_feature": bool(sigma),
            "own_yara": any(e.get("rule_origin") in ("project", "course") for e in yara),
            "candidate_yara": any(e.get("rule_origin") in CANDIDATE_ORIGINS for e in yara),
            "feature_union": bool(yara or sigma)}


def merge_view(raw, view, label):
    """Add rules seen only in a decoded view. The raw-byte status is never downgraded."""
    known = {item["rule_id"] for item in raw["evidence"]}
    added = [{**item, "view": label} for item in view["evidence"] if item["rule_id"] not in known]
    if not added:
        return raw
    merged = {**raw, "evidence": raw["evidence"] + added,
              "risk_signal": raw["risk_signal"] or view["risk_signal"]}
    if raw["status"] == "no_match":
        merged["status"] = "matched"
    if merged["risk_signal"]:
        merged.pop("informational_only", None)
    return merged


def engine_result(name, status, *, engine_version, artifact_version=None, elapsed_ms=0.0,
                  evidence=None, risk_signal=None, **extra):
    return {"engine_id": name, "engine_version": engine_version, "artifact_version": artifact_version,
            "status": status, "elapsed_ms": elapsed_ms, "evidence": evidence or [], **extra,
            "risk_signal": risk_signal}


def probe(engine) -> bool:
    if engine is None or not hasattr(engine, "probe"):
        return True
    try:
        return engine.probe()
    except Exception:
        return False


class StaticScanner:
    def __init__(self, database: HashDatabase, yara_engine=None, clamav_engine=None,
                 max_workers: int = 4, cache_capacity: int = 512, ml_engine=None, ssdeep_backend=None, sigma=None):
        self.sigma = sigma
        self.database = database
        self.yara_engine = yara_engine
        self.clamav_engine = clamav_engine
        self.ml_engine = ml_engine
        self.ssdeep_backend = ssdeep_backend
        self.max_workers = max_workers
        self.cache = OrderedDict()
        self.cache_capacity = cache_capacity
        self.cache_lock = Lock()
        self.database_version = hashlib.sha256(json.dumps(database.records, sort_keys=True).encode()).hexdigest()[:16]
        self.fuzzy_version = FUZZY_VERSION + (" " + ssdeep_backend.engine_version if ssdeep_backend is not None else "")

    def _artifacts(self):
        return (SCAN_POLICY_VERSION, FEATURE_VERSION, self.fuzzy_version,
                self.database_version, getattr(self.yara_engine, "artifact_version", None),
                getattr(self.clamav_engine, "artifact_version", None),
                getattr(self.ml_engine, "artifact_version", None),
                getattr(self.ssdeep_backend, "engine_version", None),
                getattr(self.sigma, "artifact_version", None))

    def scan(self, data: bytes) -> dict:
        analysis = inspect_file(data, validate_pe)
        started = time.perf_counter()
        clamav_ready = self.clamav_engine is None or probe(self.clamav_engine)
        clamav_probe_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        digest = hashlib.sha256(data).hexdigest()
        hash_ms = (time.perf_counter() - started) * 1000

        # The cache key includes every artifact version, so a rule/model change never reuses old reports.
        key = (digest, self._artifacts())
        # A miss cannot reuse stale evidence, so only probe the ML assets when a cached report could be returned.
        if clamav_ready and key in self.cache and (not analysis["pe_valid"] or probe(self.ml_engine)):
            with self.cache_lock:
                cached = self.cache.get(key)
                if cached is not None:
                    self.cache.move_to_end(key)
            if cached is not None:
                report = copy.deepcopy(cached)
                report["cached"] = True
                return report

        hash_args = (data, self.database, digest)
        if self.ssdeep_backend is not None:
            hash_args += (self.ssdeep_backend.hash,)
        # Large files: overlap fuzzy hashing with the other engines; small files: hash inline.
        overlap_hashes = len(data) >= 1024**2
        hashes = None if overlap_hashes else hash_scan(*hash_args)
        configured = [("yara_x", self.yara_engine), ("clamav", self.clamav_engine)]
        if self.ml_engine is not None and analysis["pe_valid"] and len(data) <= 16 * 1024**2:
            configured.append(("lightgbm", self.ml_engine))

        if self.sigma is not None:
            configured.append(("sigma_static", self.sigma))
        with ThreadPoolExecutor(max_workers=len(configured) + int(overlap_hashes)) as pool:
            hash_future = pool.submit(hash_scan, *hash_args) if overlap_hashes else None
            futures = {name: pool.submit(self._run_engine, name, engine, data, analysis)
                       for name, engine in configured
                       if engine is not None and (name != "clamav" or clamav_ready)}
            if hash_future is not None:
                hashes = hash_future.result()
            exact, fuzzy = hashes["exact"], hashes["fuzzy"]
            engines = {
                "sha256": engine_result(
                    "sha256", exact["status"], engine_version="sha256", artifact_version=self.database_version,
                    elapsed_ms=round(hash_ms + exact["elapsed_ms"], 6), evidence=exact["evidence"],
                    risk_signal="malicious" if any(r.get("verdict") == "malicious" for r in exact["evidence"]) else None),
                "fuzzy": engine_result(
                    "fuzzy", fuzzy["status"], engine_version=self.fuzzy_version, artifact_version=self.database_version,
                    elapsed_ms=round(fuzzy["elapsed_ms"], 6), evidence=fuzzy["evidence"], hashes=fuzzy["hashes"],
                    reason=fuzzy.get("reason"), algorithm_errors=fuzzy.get("algorithm_errors", {}),
                    risk_signal="suspicious" if fuzzy["evidence"] else None),
            }
            for name, engine in configured:
                if engine is None:
                    engines[name] = engine_result(name, "unavailable", engine_version="unavailable")
                elif name not in futures:  # ClamAV daemon did not answer the probe.
                    engines[name] = engine_result(
                        name, "unavailable", engine_version=getattr(engine, "engine_version", "unknown"),
                        artifact_version=getattr(engine, "artifact_version", None),
                        elapsed_ms=round(clamav_probe_ms, 3))
            for name, future in futures.items():
                engines[name] = future.result()

        if "lightgbm" not in engines:
            if not analysis["pe_valid"] or len(data) > 16 * 1024**2:
                engines["lightgbm"] = engine_result(
                    "lightgbm", "not_applicable", engine_version="LightGBM/4.6.0 EMBER2024/v3",
                    artifact_version=getattr(self.ml_engine, "artifact_version", None),
                    reason="model_input_byte_budget" if len(data) > 16 * 1024**2 and data.startswith(b"MZ") else "non_validated_pe")
            else:
                engines["lightgbm"] = engine_result("lightgbm", "unavailable", engine_version="unavailable",
                                                     reason="model_not_configured")
        views = self._scan_pdf_view(data, analysis, engines) if data.startswith(b"%PDF-") else None
        # Review-only observations are not folded into the calibrated engine verdict.
        # A raw token or a document form is not independent proof of maliciousness.
        signals = review_flags(engines)
        report = {"sha256": digest, "size_bytes": len(data), "verdict": self._verdict(engines, exact),
                  "engines": engines, "cached": False, "file_analysis": analysis,
                  "review_required": bool(analysis["review_signals"] or signals["sigma_feature"]),
                  "feature_review": signals,
                  "scan_policy_version": SCAN_POLICY_VERSION}
        if views is not None:
            report["static_views"] = views
        incomplete = [name for name, item in engines.items()
                      if item["status"] not in CACHEABLE or item.get("algorithm_errors")
                      or item.get("reason") in {"fuzzy_byte_budget", "model_input_byte_budget", "generic_rules_not_enabled"}]
        report["scan_coverage"] = {"byte_engines": "incomplete" if incomplete else "complete_applicable",
                                   "incomplete_engines": incomplete,
                                   "container_members": "not_scanned" if analysis["file_type"] in {"zip", "7z", "rar", "tar", "gzip"} else "not_applicable"}
        report["fusion"] = {"policy_id": "evidence-or-v1",
                            "positive_engines": [name for name, item in engines.items() if item.get("risk_signal")],
                            "review_signals": analysis["review_signals"],
                            "abstained_engines": [name for name, item in engines.items()
                                                  if item["status"] not in {"matched", "no_match", "not_applicable"}
                                                  or item.get("algorithm_errors")],
                            "ml_score_calibrated_probability": False,
                            "deployment_fpr_guaranteed": False}
        # Optional unconfigured ML has a stable explicit unavailable status; configured
        # unavailable or failed engines are never cached as complete.
        cache_statuses = {item["status"] for name, item in engines.items()
                          if not (name == "lightgbm" and self.ml_engine is None)}
        if (clamav_ready and cache_statuses <= CACHEABLE and self.cache_capacity > 0
                and not fuzzy.get("algorithm_errors") and fuzzy.get("reason") != "fuzzy_byte_budget"):
            with self.cache_lock:
                self.cache[key] = copy.deepcopy(report)
                if len(self.cache) > self.cache_capacity:
                    self.cache.popitem(last=False)
        return report

    def _scan_pdf_view(self, data, analysis, engines):
        """Scan bounded Flate output with the rule engines. Raw bytes were already scanned."""
        started = time.perf_counter()
        try:
            pdf = normalize_pdf(data)
        except Exception as exc:
            pdf = {"data": None, "streams": [], "gaps": [{"reason": "pdf_view_" + type(exc).__name__}]}
        gaps = [gap["reason"] for gap in pdf["gaps"]]
        if pdf["data"] is not None:
            for name, engine in (("yara_x", self.yara_engine), ("sigma_static", self.sigma)):
                if engine is None or engines[name]["status"] not in {"matched", "no_match"}:
                    continue
                result = self._run_engine(name, engine, pdf["data"], analysis)
                if result["status"] in {"matched", "no_match"}:
                    engines[name] = merge_view(engines[name], result, "pdf_flate")
                else:
                    gaps.append(f"pdf_view_{name}_{result['status']}")
        return {"kind": "pdf_flate", "streams": len(pdf["streams"]),
                "decoded_bytes": sum(s["decoded_bytes"] for s in pdf["streams"]),
                "gaps": dict(Counter(gaps)),
                "elapsed_ms": round((time.perf_counter() - started) * 1000, 3)}

    def scan_tree(self, data: bytes) -> dict:
        """Interactive/API scan of root bytes plus bounded readable archive members."""
        report = self.scan(data)
        tree = inspect_archive(data, self.scan)
        if tree["status"] != "not_applicable":
            report["archive_coverage"] = tree
            report["scan_coverage"]["container_members"] = tree["status"]
            report["review_required"] = bool(report["review_required"] or tree["child_alert_count"]
                                             or tree["child_review_count"])
        return report

    @staticmethod
    def _verdict(engines, exact):
        """evidence-or-v1: reviewed exact hash decides; any other alert is only 'suspicious'."""
        if engines["sha256"]["risk_signal"] == "malicious":
            return "malicious"
        if any(item["risk_signal"] == "suspicious" for item in engines.values()):
            return "suspicious"
        if any(record.get("verdict") == "benign" for record in exact["evidence"]):
            return "benign"
        return "undetermined"

    @staticmethod
    def _run_engine(name, engine, data, analysis=None):
        started = time.perf_counter()
        try:
            if name == "yara_x" and hasattr(engine, "scan_typed") and analysis is not None:
                return engine.scan_typed(data, analysis)
            return engine.scan(data)
        except Exception:
            return engine_result(name, "error", engine_version="unknown",
                                 artifact_version=getattr(engine, "artifact_version", None),
                                 elapsed_ms=round((time.perf_counter() - started) * 1000, 3))

    def scan_many(self, files: list[bytes]) -> list[dict]:
        digests = [hashlib.sha256(data).hexdigest() for data in files]
        first_index = {}
        for index, digest in enumerate(digests):
            first_index.setdefault(digest, index)
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {index: pool.submit(self.scan_tree, files[index]) for index in first_index.values()}
            unique = {index: future.result() for index, future in futures.items()}
        results = []
        for digest in digests:
            index = first_index[digest]
            report = copy.deepcopy(unique[index])
            if len(results) != index:
                report["duplicate_of"] = index
            results.append(report)
        return results
