import copy
import hashlib
import json
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from importlib.metadata import version
from threading import Lock

from .file_formats import require_static_format
from .hashes import HashDatabase, hash_scan
from .pe import validate_pe

# Installed package versions cannot change inside a running process.
FUZZY_VERSION = f"tlsh-python/{version('tlsh-python')} ppdeep/{version('ppdeep')}"
CACHEABLE = {"matched", "no_match"}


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
                 max_workers: int = 4, cache_capacity: int = 512, ml_engine=None, ssdeep_backend=None):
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
        return (self.database_version, getattr(self.yara_engine, "artifact_version", None),
                getattr(self.clamav_engine, "artifact_version", None),
                getattr(self.ml_engine, "artifact_version", None),
                getattr(self.ssdeep_backend, "engine_version", None))

    def scan(self, data: bytes, *, include_other: bool = False, scan_invalid_pe: bool = False) -> dict:
        file_format = require_static_format(data, include_other=include_other)
        is_pe = file_format == "pe"
        if is_pe:
            try:
                validate_pe(data)
            except ValueError:
                if not scan_invalid_pe:
                    raise
                # The offline archive pilot can retain generic evidence even
                # when PE validation failed. Never send these bytes to ML.
                file_format, is_pe = "invalid_pe", False
        started = time.perf_counter()
        clamav_ready = self.clamav_engine is None or probe(self.clamav_engine)
        clamav_probe_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        digest = hashlib.sha256(data).hexdigest()
        hash_ms = (time.perf_counter() - started) * 1000

        # The cache key includes every artifact version, so a rule/model change never reuses old reports.
        key = (digest, self._artifacts())
        # A miss cannot reuse stale evidence, so only probe the ML assets when a cached report could be returned.
        if clamav_ready and key in self.cache and (not is_pe or probe(self.ml_engine)):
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
        if is_pe and self.ml_engine is not None:
            configured.append(("lightgbm", self.ml_engine))

        with ThreadPoolExecutor(max_workers=4 if overlap_hashes else 3) as pool:
            hash_future = pool.submit(hash_scan, *hash_args) if overlap_hashes else None
            futures = {name: pool.submit(self._run_engine, name, engine, data)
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
                    risk_signal="suspicious" if fuzzy["evidence"] else None, **({"reason":fuzzy["reason"]} if "reason" in fuzzy else {})),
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

        if not is_pe:
            engines["lightgbm"] = engine_result("lightgbm", "not_applicable", engine_version="not_applicable",
                                                reason="pe_validation_failed" if file_format == "invalid_pe"
                                                else "pe_model_requires_pe")
        report = {"sha256": digest, "size_bytes": len(data), "verdict": self._verdict(engines, exact),
                  "engines": engines, "cached": False}
        if not is_pe:
            report["file_format"] = file_format
        report["fusion"] = {"policy_id": "evidence-or-v1",
                            "positive_engines": [name for name, item in engines.items() if item.get("risk_signal")],
                            "abstained_engines": [name for name, item in engines.items()
                                                  if item["status"] not in {"matched", "no_match", "not_applicable"}],
                            "ml_score_calibrated_probability": False,
                            "deployment_fpr_guaranteed": False}
        if clamav_ready and all(item["status"] in CACHEABLE
                                for name, item in engines.items() if is_pe or name != "lightgbm"):
            with self.cache_lock:
                self.cache[key] = copy.deepcopy(report)
                if len(self.cache) > self.cache_capacity:
                    self.cache.popitem(last=False)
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
    def _run_engine(name, engine, data):
        started = time.perf_counter()
        try:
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
            futures = {index: pool.submit(self.scan, files[index]) for index in first_index.values()}
            unique = {index: future.result() for index, future in futures.items()}
        results = []
        for digest in digests:
            index = first_index[digest]
            report = copy.deepcopy(unique[index])
            if len(results) != index:
                report["duplicate_of"] = index
            results.append(report)
        return results
