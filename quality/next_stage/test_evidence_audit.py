import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from evidence_audit import load_run, summarize, compare, validate_manifest


def row(i, label='benign', source='benign', split='confirmation', digest=None):
    return dict(id=str(i),path=f'{i}.bin',sha256=digest or hashlib.sha256(str(i).encode()).hexdigest(),source_kind=source,source='synthetic test only',cohort='unit test',label=label,label_basis='invented for unit test',split=split,group=str(i))


def result(r, verdict='undetermined', status='completed', yara='no_match'):
    x={**r,'status':status,'elapsed_ms':3,'actual_sha256':r['sha256'],'size_bytes':1}
    if status=='completed': x['report']={'sha256':r['sha256'],'size_bytes':1,'verdict':verdict,'engines':{'sha256':{'status':'no_match'},'yara_x':{'status':yara},'clamav':{'status':'unavailable'}}}
    return x


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
    def run_data(self, rows, results, name='run'):
        manifest={'schema':1,'files':rows}; path=self.root/'manifest.json'; path.write_text(json.dumps(manifest),encoding='utf-8')
        d=self.root/name; d.mkdir(); (d/'protocol.json').write_text(json.dumps({'manifest_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'manifest':manifest,'rules_sha256':{'rules/x':'a'*64},'platform':'fixture','python':'fixture'}),encoding='utf-8'); (d/'files.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in results),encoding='utf-8'); return path,d
    def test_counts(self):
        r=[row(1,'malicious','course'),row(2),row(3,'malicious','course'),row(4),row(5,'malicious','fixture'),row(6,'unknown','other'),row(7,'benign','benign','development')]
        p,d=self.run_data(r,[result(r[0],'suspicious'),result(r[1],'suspicious'),result(r[2]),result(r[3],yara='error'),result(r[4],'suspicious'),result(r[5]),result(r[6])]); s=summarize(load_run(p,d)); m=s['metrics']['product']; self.assertEqual(m['counts'],dict(tp=1,fp=1,tn=0,fn=1,abstain_malicious=0,abstain_benign=1,unknown_label=1)); self.assertEqual(m['labelled_coverage'],.75); self.assertEqual(s['fixture_rows'],1); self.assertIsNone(s['metrics']['clamav']['fpr'])
    def test_empty(self):
        p,d=self.run_data([],[]); self.assertIsNone(summarize(load_run(p,d))['metrics']['product']['recall'])
    def test_duplicate(self):
        a=row(1); b=row(2,digest=a['sha256']); p,d=self.run_data([a,b],[result(a),result(b,status='duplicate')]); self.assertEqual(summarize(load_run(p,d))['metrics']['product']['counts']['tn'],1)
    def test_failed_duplicate(self):
        a=row(1); b=row(2,digest=a['sha256']); p,d=self.run_data([a,b],[result(a,status='failed'),result(b,status='duplicate')]); s=summarize(load_run(p,d)); self.assertEqual(s['metrics']['product']['counts']['abstain_benign'],1); self.assertEqual(s['duplicates_without_completed'],[a['sha256']])
    def test_missing(self):
        a=row(1); p,d=self.run_data([a],[]); self.assertRaises(ValueError,load_run,p,d)
    def test_repeated_id(self):
        a=row(1); p,d=self.run_data([a],[result(a),result(a)]); self.assertRaises(ValueError,load_run,p,d)
    def test_tampered_manifest(self):
        a=row(1); p,d=self.run_data([a],[result(a)]); p.write_bytes(p.read_bytes()+b' '); self.assertRaises(ValueError,load_run,p,d)
    def test_tampered_report(self):
        a=row(1); r=result(a); r['report']['sha256']='0'*64; p,d=self.run_data([a],[r]); self.assertRaises(ValueError,load_run,p,d)
    def test_tampered_label(self):
        a=row(1); r=result(a); r['label']='malicious'; p,d=self.run_data([a],[r]); self.assertRaises(ValueError,load_run,p,d)
    def test_split_leakage(self):
        a=row(1); b=row(2,split='development',digest=a['sha256']); self.assertRaises(ValueError,validate_manifest,{'schema':1,'files':[a,b]})
    def test_source_leakage(self):
        a=row(1); b=row(2,source='fixture',digest=a['sha256']); self.assertRaises(ValueError,validate_manifest,{'schema':1,'files':[a,b]})
    def test_compare(self):
        a=row(1,'malicious','course'); b=row(2); p,d=self.run_data([a,b],[result(a),result(b)]); old=load_run(p,d); p,d=self.run_data([a,b],[result(a,'suspicious'),result(b,'suspicious')],name='candidate'); c=compare(old,load_run(p,d)); self.assertEqual(c['transition_counts'],{'malicious:no_alert->alert':1,'benign:no_alert->alert':1})
    def test_zero_fpr_interval(self):
        a=row(1); p,d=self.run_data([a],[result(a)]); self.assertAlmostEqual(summarize(load_run(p,d))['metrics']['product']['fpr_zero_one_sided_95_upper'],.95)
    def test_yara_origin(self):
        a=row(1); r=result(a,'suspicious',yara='matched'); r['report']['engines']['yara_x']['evidence']=[{'rule_origin':'report_candidate'},{'rule_origin':'report_candidate'}]; p,d=self.run_data([a],[r]); self.assertEqual(summarize(load_run(p,d))['yara_origin_unique_hit_files'],{'report_candidate':1})
    def test_negative_time(self):
        a=row(1); r=result(a); r['elapsed_ms']=-1; p,d=self.run_data([a],[r]); self.assertRaises(ValueError,load_run,p,d)

if __name__=='__main__': unittest.main()
