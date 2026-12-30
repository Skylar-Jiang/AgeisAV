"""Static scanning entry point: stdin bytes and a bounded JSON report."""
import json
import sys
import time

from .process_qos import request_full_speed
from .scan_process import MAX_REPORT, contain_worker


def standby_scanner():
    """Load rules and start the model before any input exists. Setup errors propagate as in a cold worker."""
    started = time.perf_counter()
    from .runtime import build_scanner
    import_ms = (time.perf_counter() - started) * 1000
    scanner = build_scanner(use_yara_bundle=True, enable_ml=True, worker_overlap=True)
    if scanner.ml_engine is not None:
        scanner.ml_engine.start_standby()
    scanner.yara_engine = scanner.worker_yara_loader()
    scanner.worker_yara_loader = None
    return scanner, import_ms


def main(*, include_other=False, scan_invalid_pe=False, defer_ml=False, clamav_timeout=None, standby=False):
    contain_worker()
    request_full_speed()
    from .file_formats import require_static_format
    from .limits import file_limit
    prepared = standby_scanner() if standby else None
    data = sys.stdin.buffer.read(file_limit()+1)
    if len(data)>file_limit():
        raise ValueError('File too large')
    try:
        file_format = require_static_format(data, include_other=include_other)
        # Unsupported input needs no engine imports or asset verification.
        if prepared is not None:
            scanner, import_ms = prepared
        else:
            import_started = time.perf_counter()
            from .runtime import build_scanner
            import_ms = (time.perf_counter() - import_started) * 1000
            scanner = build_scanner(use_yara_bundle=True, enable_ml=file_format == "pe",
                                    worker_overlap=True)
        scanner.cache_capacity = 0  # This worker returns exactly one report.
        if clamav_timeout is not None:
            scanner.clamav_engine.timeout_seconds = clamav_timeout
        message = {'report':scanner.scan(data, include_other=include_other, scan_invalid_pe=scan_invalid_pe,
                                         defer_ml=defer_ml)}
        message['report']['worker_stages'] = {
            name: {'elapsed_ms': round(value, 3)} for name, value in
            dict(runtime_import=import_ms, **scanner.setup_timings_ms).items()}
        if prepared is not None:
            # The stages above ran before this input arrived and are not part of its wall time.
            message['report']['worker_standby'] = True
    except ValueError as error:
        message = {'invalid':str(error)[:200]}
    raw = json.dumps(message,ensure_ascii=False).encode('utf-8')
    if len(raw)>MAX_REPORT:
        raise RuntimeError('Report too large')
    sys.stdout.buffer.write(raw)


if __name__ == '__main__':
    main(include_other='--include-other' in sys.argv[1:], standby='--standby' in sys.argv[1:])
