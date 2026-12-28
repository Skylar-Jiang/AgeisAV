"""Offline static Sigma. Only necessary literals may exclude a feature set."""
import hashlib
import time

import yara_x

from . import static_sigma


class CourseSigma:
    def __init__(self):
        self.rules = []
        self.recipes = {}
        digest = hashlib.sha256()
        for folder in ("static_course", "archive2025_static"):
            root = static_sigma.ASSETS.parent / folder
            manifest = (root / "manifest.json").read_bytes()
            rules, recipes = static_sigma.load_assets(root)
            if manifest != (root / "manifest.json").read_bytes() or self.recipes.keys() & recipes.keys():
                raise ValueError("Changed or overlapping static Sigma assets")
            digest.update(hashlib.sha256(manifest).digest())
            self.rules.extend(rules)
            self.recipes.update(recipes)
        self.artifact_version = digest.hexdigest()
        self.limit = static_sigma.input_limit()
        self.always = set()
        self.guards = {}
        source = []
        for name, recipe in self.recipes.items():
            required = static_sigma._required_literals(name, recipe)
            if not required:
                self.always.add(name)
                continue
            # A prefix suffices. Ignore word boundaries here, then verify the
            # full expression with the original Sigma evaluator on every hit.
            spec = max((recipe["patterns"][k] for k in required), key=lambda p: len(p["value"]))
            if spec["kind"] == "bytes":
                literal = bytes.fromhex(spec["value"])
                flags = ""
            else:
                literal = spec["value"].encode("ascii")
                flags = " ".join(k for k in ("ascii", "wide", "nocase") if spec[k])
            if len(literal) < 4:
                self.always.add(name)
                continue
            key = f"guard_{len(source)}"
            self.guards[key] = name
            pattern = "".join(f"\\x{b:02x}" for b in literal[:32])
            source.append(f'rule {key} {{ strings: $a = "{pattern}" {flags} condition: $a }}')
        self.compiled = yara_x.compile("\n".join(source))

    def matches(self, data):
        scanner = yara_x.Scanner(self.compiled)
        scanner.set_timeout(3)
        candidates = self.always.union(self.guards[r.identifier] for r in scanner.scan(data).matching_rules)
        rules = [r for r in self.rules if r["x_aegisav"]["feature_set"] in candidates]
        recipes = {name: self.recipes[name] for name in candidates}
        return static_sigma.analyze(data, (rules, recipes))["matches"]

    def scan(self, data):
        started = time.perf_counter()
        matches = []
        if len(data) > self.limit:
            status = "size_limit"
        else:
            try:
                matches = self.matches(data)
                status = "matched" if matches else "no_match"
            except yara_x.TimeoutError:
                status = "timeout"
        return {"engine_id": "sigma_static", "engine_version": "static-file-v1",
                "artifact_version": self.artifact_version, "status": status,
                "elapsed_ms": (time.perf_counter() - started) * 1000,
                "risk_signal": None, "evidence": matches}
