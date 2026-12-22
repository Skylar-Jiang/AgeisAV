import io
import zipfile
import pytest
from vm.apk_yara import APKYara


class Engine:
    metadata={}
    artifact_version='fixture'
    def scan(self, raw):
        return {'status':'timeout' if raw==b'slow' else 'matched' if raw==b'fixture-marker' else 'no_match',
            'evidence':[{'rule_id':'Fixture_Feature_Marker'}] if raw==b'fixture-marker' else [],'risk_signal':None}


def apk(extra=(), *, manifest=b'fixture'):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr('AndroidManifest.xml',manifest)
        z.writestr('classes.dex',b'dex\n035\0fixture')
        for name,raw in extra:z.writestr(name,raw)
    return out.getvalue()


def test_apk_all_members_including_empty_and_interior_hit():
    result=APKYara(Engine()).scan(apk([('assets/payload',b'fixture-marker'),('empty',b'')]))
    assert result['status']=='matched'
    assert result['archive_coverage']['complete']
    assert result['archive_coverage']['regular_files_scanned']==4
    assert result['evidence'][0]['scope']=='apk_member'
    assert result['evidence'][0]['member_sha256']==result['archive_coverage']['members'][2]['sha256']


def test_timeout_or_budget_never_becomes_negative():
    result=APKYara(Engine()).scan(apk([('assets/data',b'slow')]))
    assert result['status']=='timeout' and not result['archive_coverage']['complete']
    result=APKYara(Engine(),deadline_seconds=0).scan(apk())
    assert result['status']=='timeout'
    result=APKYara(Engine()).scan(apk([('../escape',b'fixture-marker')]))
    assert result['status']=='error'


def test_bad_crc_or_directory_limits_fail_closed():
    raw=bytearray(apk())
    # Corrupt the expected CRC in the central directory.
    offset=raw.index(b'PK\x01\x02')
    raw[offset+16]^=1
    result=APKYara(Engine()).scan(bytes(raw))
    assert result['status']=='error' and not result['archive_coverage']['complete']
    assert APKYara(Engine()).scan(apk([(f'a{i}',b'') for i in range(4095)]))['status']=='error'


def test_more_than_2048_inert_members_are_scanned_without_skipping():
    result=APKYara(Engine()).scan(apk([(f'assets/a{i}',b'') for i in range(3719)]))
    assert result['status']=='no_match' and result['archive_coverage']['complete']
    assert result['archive_coverage']['regular_files_scanned']==3721


def test_nested_members_and_non_apk_fail_closed():
    nested=io.BytesIO()
    with zipfile.ZipFile(nested,'w') as z:z.writestr('payload',b'fixture-marker')
    result=APKYara(Engine()).scan(apk([('assets/inner.zip',nested.getvalue())]))
    assert result['status']=='matched' and result['archive_coverage']['complete']
    assert result['archive_coverage']['regular_files_scanned']==4
    assert APKYara(Engine()).scan(nested.getvalue())['status']=='error'
    direct=APKYara(Engine()).scan(b'ordinary-inert-control')
    assert direct['status']=='no_match' and 'archive_coverage' not in direct


def test_rejected_nested_directory_preserves_later_sibling_evidence():
    nested=io.BytesIO()
    with zipfile.ZipFile(nested,'w') as archive:
        for i in range(513):
            archive.writestr(str(i),b'fixture-marker')
    result=APKYara(Engine()).scan(apk([('assets/inner.zip',nested.getvalue()),
                                       ('assets/later',b'fixture-marker')]))
    coverage=result['archive_coverage']
    assert result['status']=='error' and not coverage['complete']
    assert coverage['failures']==['nested_catalog_rejected']
    assert coverage['members'][-2]['nested_status']=='catalog_rejected'
    assert len(result['evidence'])==1 and result['evidence'][0]['member']==coverage['members'][-1]['member']
