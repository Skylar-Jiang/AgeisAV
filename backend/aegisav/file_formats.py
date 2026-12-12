import re


# A format signature for routing, independent of the filename. Full PDF parsing
# is left to the applicable scanning engines.
PDF_HEADER = re.compile(rb"%PDF-(?:1\.[0-7]|2\.0)[\r\n]")


def static_format(prefix: bytes) -> str | None:
    if prefix.startswith(b"MZ"):
        return "pe"
    if PDF_HEADER.match(prefix):
        return "pdf"
    return None


def require_static_format(data: bytes, *, include_other: bool = False) -> str:
    kind = static_format(data)
    if kind is None:
        if include_other and data:
            return "other"
        raise ValueError("Input is not a supported PE or PDF file")
    return kind
