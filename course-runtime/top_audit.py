"""Count archive ordinals separately from diagnostic rows for the same container."""
from collections import Counter
import re


class TopAudit:
    def __init__(self, archive, expected=65536):
        self.pattern = re.compile(re.escape(archive) + r"!/([1-9][0-9]*):")
        self.expected = expected
        self.primary = {}
        self.extra = {}
        self.stats = Counter()
        self.diagnostics = Counter()

    def add(self, path, status):
        match = self.pattern.match(path)
        if not match or not 1 <= (ordinal := int(match[1])) <= self.expected:
            raise ValueError("Invalid archive or root ordinal")
        # Container diagnostics can precede the actual scan of the container bytes.
        if path.count("!/") != 1:
            return
        if status in {"archive_error", "skipped_nested_depth", "skipped_nested_budget",
                      "skipped_unsupported_archive"}:
            self.extra.setdefault(ordinal, []).append(path)
            self.diagnostics[status] += 1
        else:
            if status not in {"member_processed", "container_processed", "member_read_error",
                              "skipped_non_regular", "skipped_size_limit", "skipped_unsafe_path"}:
                raise ValueError(f"Unknown primary status at ordinal {ordinal}")
            if ordinal in self.primary:
                raise ValueError(f"Duplicate primary ordinal {ordinal}")
            self.primary[ordinal] = (path, status)
            self.stats[status] += 1

    def finish(self):
        if len(self.primary) != self.expected:
            raise ValueError(f"Missing {self.expected - len(self.primary)} primary entries")
        for ordinal, paths in self.extra.items():
            for path in paths:
                if self.primary[ordinal] != (path, "container_processed"):
                    raise ValueError(f"Unmatched container diagnostic at ordinal {ordinal}")
        return {
            "top_level_rows": len(self.primary),
            "top_level_status": dict(self.stats),
            "top_level_diagnostic_rows": self.diagnostics.total(),
            "top_level_diagnostics": dict(self.diagnostics),
            "top_level_diagnostic_ordinals": sorted(self.extra),
        }
