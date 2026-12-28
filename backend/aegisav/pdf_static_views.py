"""Bounded PDF Flate stream normalization for static inspection, never rendering."""
import re
import zlib


def normalize(data, *, max_streams=64, max_expanded=16*1024**2, max_ratio=500):
    if not isinstance(data,bytes):raise TypeError('Expected immutable bytes')
    if any(type(v) is not int or v<1 for v in (max_streams,max_expanded,max_ratio)):
        raise ValueError('Invalid PDF normalization limits')
    result={'data':None,'streams':[],'gaps':[],'sample_execution':False,'rendered':False,
            'scope':'single FlateDecode filter; direct/scalar lengths or bounded zlib EOF boundary recovery; other filters raw-scanned'}
    if not data.startswith(b'%PDF-'):return result
    if re.search(rb'/Encrypt\b',data):
        result['gaps'].append({'reason':'encrypted_pdf_not_attempted'});return result
    scalars={(int(m[1]),int(m[2])):int(m[3]) for m in re.finditer(
        rb'\b([0-9]{1,9})\s+([0-9]{1,5})\s+obj\s+([0-9]{1,10})\s+endobj\b',data)}
    chunks=[];used=0;seen=0;last_stream_end=0
    for match in re.finditer(rb'\b([0-9]{1,9})\s+([0-9]{1,5})\s+obj\b',data):
        if match.start()<last_stream_end:continue
        start=match.end();end=data.find(b'stream',start,min(len(data),start+4096))
        if end<0:continue
        dictionary=data[start:end]
        if b'endobj' in dictionary:continue
        if not re.search(rb'/Filter\s*(?:/FlateDecode\b|\[\s*/FlateDecode\s*\])',dictionary):continue
        # Reject filter arrays with additional codecs rather than approximate them.
        if re.search(rb'/Filter\s*\[',dictionary) and not re.search(rb'/Filter\s*\[\s*/FlateDecode\s*\]',dictionary):continue
        identity={'object':int(match[1]),'generation':int(match[2])}
        if seen>=max_streams:
            result['gaps'].append({**identity,'reason':'pdf_stream_count_limit'});break
        seen+=1
        direct=re.search(rb'/Length\s+([0-9]{1,10})\s*(?:/|>>)',dictionary)
        reference=re.search(rb'/Length\s+([0-9]{1,9})\s+([0-9]{1,5})\s+R\b',dictionary)
        length=scalars.get((int(reference[1]),int(reference[2]))) if reference else int(direct[1]) if direct else None
        at=end+6
        if data[at:at+2]==b'\r\n':at+=2
        elif data[at:at+1] in (b'\r',b'\n'):at+=1
        else:
            result['gaps'].append({**identity,'reason':'invalid_pdf_stream_newline'});continue
        whitespace=b'\0\t\n\f\r '
        declared_valid=(length is not None and length>=0 and at+length<=len(data)
                        and data[at+length:at+length+32].lstrip(whitespace).startswith(b'endstream'))
        # Malformed exploit PDFs may lie about /Length. An exact zlib EOF plus
        # a following endstream gives a bounded, verifiable static boundary.
        # Do not guess a password, execute a viewer, or decode arbitrary code.
        finish=at+length if declared_valid else len(data)
        payload=data[at:finish]
        bound=min(max_expanded-used,max(1,len(payload))*max_ratio)
        if bound<=0:
            result['gaps'].append({**identity,'reason':'pdf_expanded_byte_limit'});break
        try:
            decoder=zlib.decompressobj();decoded=decoder.decompress(payload,bound+1)
        except zlib.error:
            result['gaps'].append({**identity,'reason':'invalid_pdf_flate_stream'});continue
        if len(decoded)>bound or not decoder.eof or decoder.unconsumed_tail:
            result['gaps'].append({**identity,'reason':'pdf_expanded_or_ratio_limit'});continue
        consumed=len(payload)-len(decoder.unused_data)
        actual_finish=at+consumed
        if not data[actual_finish:actual_finish+32].lstrip(whitespace).startswith(b'endstream'):
            result['gaps'].append({**identity,'reason':'invalid_pdf_stream_boundary'});continue
        if len(decoded)>max(1,consumed)*max_ratio:
            result['gaps'].append({**identity,'reason':'pdf_expanded_or_ratio_limit'});continue
        last_stream_end=actual_finish
        used+=len(decoded);chunks.append(decoded)
        result['streams'].append({**identity,'decoded_bytes':len(decoded),
            'image_dictionary':bool(re.search(rb'/Subtype\s*/Image\b',dictionary)),
            'length_recovered_from_zlib_eof':not declared_valid})
    if chunks:
        # One document-normalized view; preserve the original header and keep
        # boundaries explicit. No archive members from other files are merged.
        result['data']=data+b'\n\x00AEGISAV_PDF_FLATE_VIEW\x00\n'+b'\n\x00PDF_STREAM_BOUNDARY\x00\n'.join(chunks)
    return result
