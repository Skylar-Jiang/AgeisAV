"""Static scanning entry point: stdin bytes and a bounded JSON report."""
import json
import sys

from .scan_process import MAX_REPORT, contain_worker


def main():
    contain_worker()
    # Import the scanner factory without initializing an API or opening its database.
    from .file_formats import static_format
    from .runtime import build_scanner
    from .limits import file_limit
    data = sys.stdin.buffer.read(file_limit()+1)
    if len(data)>file_limit():
        raise ValueError('File too large')
    try:
        message = {'report':build_scanner(use_yara_bundle=True, enable_ml=static_format(data) != "pdf").scan(data)}
    except ValueError as error:
        message = {'invalid':str(error)[:200]}
    raw = json.dumps(message,ensure_ascii=False).encode('utf-8')
    if len(raw)>MAX_REPORT:
        raise RuntimeError('Report too large')
    sys.stdout.buffer.write(raw)


if __name__ == '__main__':
    main()
