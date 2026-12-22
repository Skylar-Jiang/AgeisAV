"""Opt-in, bounded APK byte scanning. No installation, extraction, or malware labeling."""
import hashlib
import io
from pathlib import Path
import time
import zipfile
import zlib

from vm.nested_zip_catalog import catalog, APK_MAX_ENTRIES


class APKYara:
    def __init__(self, engine, *, deadline_seconds=90, progress=None):
        self.engine = engine
        self.metadata = engine.metadata
        # Directory policy changes must invalidate cached reports too.
        policy_sha=hashlib.sha256(Path(catalog.__code__.co_filename).read_bytes()).hexdigest()
        self.artifact_version = hashlib.sha256((engine.artifact_version + hashlib.sha256(
            Path(__file__).read_bytes()).hexdigest() + policy_sha).encode()).hexdigest()[:16]
        self.deadline_seconds = deadline_seconds
        self.progress = progress or (lambda *_: None)

    def scan(self, raw):
        # Other formats retain their existing scanner and byte limit.
        if raw[:4] != b'PK\x03\x04':
            result = self.engine.scan(raw)
            result['artifact_version'] = self.artifact_version
            return result
        started = time.monotonic()
        run = self.engine.scan
        # Shared native scratch space is local to this single sequential walk.
        if hasattr(self.engine, 'rules'):
            import yara_x
            scanner = yara_x.Scanner(self.engine.rules)
            run = lambda data: self.engine.scan(data, _scanner=scanner)
        self.progress('yara_parent_start', 0)
        result = run(raw)
        self.progress('yara_parent_done', result['status'])
        result['artifact_version'] = self.artifact_version
        # A generic ZIP is never silently promoted into the APK profile.
        try:
            catalog(raw, profile='apk')
        except (ValueError, zipfile.BadZipFile):
            result.update(status='error', reason='apk_layout_or_budget_rejected')
            return result
        coverage = []
        evidence = list(result['evidence'])
        failures = []
        counts = {'entries': 0, 'expanded_bytes': 0}

        def walk(data, parent, depth):
            if depth > 2:
                raise ValueError('Nested ZIP depth budget')
            if depth:
                # Reject only this subtree. Global budgets still stop the entire walk.
                try:
                    catalog(data, profile='zip')
                except (ValueError, zipfile.BadZipFile):
                    coverage[-1]['nested_status'] = 'catalog_rejected'
                    failures.append('nested_catalog_rejected')
                    return
            with zipfile.ZipFile(io.BytesIO(data)) as package:
                for i, entry in enumerate(package.infolist()):
                    if time.monotonic() - started >= self.deadline_seconds:
                        raise TimeoutError('APK whole-container budget')
                    counts['entries'] += 1
                    counts['expanded_bytes'] += entry.file_size
                    if (counts['entries'] > APK_MAX_ENTRIES or counts['expanded_bytes'] > 64*1024**2
                            or entry.file_size > 16*1024**2 or entry.flag_bits & 1
                            or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                        raise ValueError('APK cumulative member budget')
                    if entry.is_dir():
                        if entry.file_size:
                            raise ValueError('Nonempty directory')
                        continue
                    with package.open(entry) as source:
                        child = source.read(entry.file_size + 1)
                    if len(child) != entry.file_size:
                        raise ValueError('APK member length mismatch')
                    # read() through EOF verifies the CRC, including empty members.
                    sha = hashlib.sha256(child).hexdigest()
                    child_result = run(child)
                    key = f'{parent}/{i}'
                    coverage.append({'member': key, 'name_sha256': hashlib.sha256(
                        entry.filename.encode()).hexdigest(), 'sha256': sha,
                        'size_bytes': len(child), 'status': child_result['status']})
                    if child_result['status'] not in ('matched', 'no_match'):
                        failures.append(child_result['status'])
                    for hit in child_result['evidence']:
                        evidence.append({**hit, 'scope': 'apk_member', 'member': key, 'member_sha256': sha})
                    if len(evidence) > 256:
                        raise ValueError('APK evidence budget')
                    if child.startswith(b'PK\x03\x04'):
                        walk(child, key, depth + 1)
                    if len(coverage) % 100 == 0:
                        self.progress('yara_members', len(coverage))

        try:
            walk(raw, 'apk', 0)
        except TimeoutError:
            failures.append('timeout')
        except (ValueError, OSError, RuntimeError, NotImplementedError, zipfile.BadZipFile, EOFError, zlib.error):
            failures.append('error')
        if result['status'] not in ('matched', 'no_match'):
            failures.append(result['status'])
        informative = bool(evidence) and all(e.get('informational') is True for e in evidence)
        result.update(status=('timeout' if 'timeout' in failures else 'error') if failures else
                      ('matched' if evidence else 'no_match'), evidence=evidence,
                      risk_signal='suspicious' if evidence and not informative else None,
                      informational_only=informative, elapsed_ms=round((time.monotonic()-started)*1000,3),
                      archive_coverage={'profile': f'apk{APK_MAX_ENTRIES}-64MiB-depth2', 'complete': not failures,
                          'scope': 'raw_parent_and_all_regular_members_yara_only',
                          **counts, 'regular_files_scanned': len(coverage), 'members': coverage,
                          'failures': sorted(set(failures))})
        self.progress('yara_archive_done', result['status'])
        return result
