import pefile


def validate_pe(data: bytes) -> None:
    if not data.startswith(b"MZ"):
        raise ValueError("Input is not a PE file")
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as exc:
        raise ValueError("Input is not a valid PE file") from exc
    except AttributeError as exc:
        # pefile can encounter invalid input before the parsed header is initialized.
        if exc.name != "header" or not isinstance(exc.obj, pefile.PE):
            raise
        raise ValueError("PE header could not be parsed") from exc
    if not pe.OPTIONAL_HEADER or not pe.sections:
        raise ValueError("Input is not a complete PE file")
    if any(section.PointerToRawData + section.SizeOfRawData > len(data)
           for section in pe.sections if section.SizeOfRawData):
        raise ValueError("Input is a truncated PE file")
