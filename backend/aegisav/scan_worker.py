"""Static scanning entry point: stdin bytes and a bounded JSON report."""
import json
import sys
import time

from .scan_process import MAX_REPORT, contain_worker


def main(*, include_other=False, scan_invalid_pe=False, defer_ml=False, clamav_timeout=None):
    contain_worker()
    from .file_formats import require_static_format
    from .limits import file_limit
    data = sys.stdin.buffer.read(file_limit()+1)
    if len(data)>file_limit():
        raise ValueError('File too large')
    try:
        file_format = require_static_format(data, include_other=include_other)
        # Unsupported input needs no engine imports or asset verification.
        import_started = time.perf_counter()
        from .runtime import build_scanner
        import_ms = (time.perf_counter() - import_started) * 1000
        scanner = build_scanner(use_yara_bundle=True, enable_ml=file_format == "pe",
                                worker_overlap=not defer_ml)
        scanner.cache_capacity = 0  # This worker returns exactly one report.
        if clamav_timeout is not None:
            scanner.clamav_engine.timeout_seconds = clamav_timeout
        message = {'report':scanner.scan(data, include_other=include_other, scan_invalid_pe=scan_invalid_pe,
                                         defer_ml=defer_ml)}
        message['report']['worker_stages'] = {
            name: {'elapsed_ms': round(value, 3)} for name, value in
            dict(runtime_import=import_ms, **scanner.setup_timings_ms).items()}
    except ValueError as error:
        message = {'invalid':str(error)[:200]}
    raw = json.dumps(message,ensure_ascii=False).encode('utf-8')
    if len(raw)>MAX_REPORT:
        raise RuntimeError('Report too large')
    sys.stdout.buffer.write(raw)


if __name__ == '__main__':
    main(include_other=sys.argv[1:] == ['--include-other'])
