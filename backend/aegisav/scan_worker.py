"""Static scanning entry point: stdin bytes and a bounded JSON report."""
import json
import sys

from .scan_process import MAX_REPORT, contain_worker


def main(*, include_other=False, scan_invalid_pe=False):
    contain_worker()
    from .file_formats import require_static_format
    from .limits import file_limit
    data = sys.stdin.buffer.read(file_limit()+1)
    if len(data)>file_limit():
        raise ValueError('File too large')
    try:
        file_format = require_static_format(data, include_other=include_other)
        # Unsupported input needs no engine imports or asset verification.
        from .runtime import build_scanner
        scanner = build_scanner(use_yara_bundle=True, enable_ml=file_format == "pe")
        message = {'report':scanner.scan(data, include_other=include_other, scan_invalid_pe=scan_invalid_pe)}
    except ValueError as error:
        message = {'invalid':str(error)[:200]}
    raw = json.dumps(message,ensure_ascii=False).encode('utf-8')
    if len(raw)>MAX_REPORT:
        raise RuntimeError('Report too large')
    sys.stdout.buffer.write(raw)


if __name__ == '__main__':
    main()
