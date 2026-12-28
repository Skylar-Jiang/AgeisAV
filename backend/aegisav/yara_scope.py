"""Runtime YARA routing. Candidate pack is opt-in, not silently promoted."""
import hashlib
import json
from .scanner import engine_result


class ScopedYara:
    def __init__(self, pe_engine, generic_engine=None, *, generic_state="not_enabled", engine_version="unknown"):
        self.pe_engine = pe_engine
        self.generic_engine = generic_engine
        self.generic_state = generic_state
        self.engine_version = engine_version
        self.metadata = {}
        for engine in (pe_engine, generic_engine):
            if engine is not None:
                self.metadata.update(engine.metadata)
        identity = {"pe": getattr(pe_engine, "artifact_version", None),
                    "generic": getattr(generic_engine, "artifact_version", None),
                    "generic_state": generic_state, "routing": "validated-pe-or-generic-v1",
                    "engine_version": engine_version}
        self.artifact_version = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:16]

    def probe(self):
        return self.pe_engine is not None or self.generic_engine is not None

    def scan(self, data):
        from .file_features import inspect_file
        from .pe import validate_pe
        return self.scan_typed(data, inspect_file(data, validate_pe))

    def scan_typed(self, data, analysis):
        if analysis.get("pe_valid"):
            selected, scope = self.pe_engine, "validated_pe"
            missing_reason = "pe_rules_unavailable"
        else:
            selected, scope = self.generic_engine, "generic_document_script_candidates"
            missing_reason = "generic_rules_" + self.generic_state
        if selected is None:
            status = "not_applicable" if missing_reason == "generic_rules_not_enabled" else "unavailable"
            return engine_result("yara_x", status, engine_version=self.engine_version,
                                 artifact_version=self.artifact_version, scope=scope,
                                 reason=missing_reason)
        result = selected.scan(data)
        result["pack_artifact_version"] = result.get("artifact_version")
        result["artifact_version"] = self.artifact_version
        result["scope"] = scope
        return result
