import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from admission_audit import audit


class AdmissionAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = 'quality/public_candidates/yara/a.yar'
        f = self.root / self.path
        f.parent.mkdir(parents=True)
        f.write_text('rule a { condition: false } rule b { condition: false }', encoding='utf-8')
        self.hash = hashlib.sha256(f.read_bytes()).hexdigest()
        repo, rev = 'https://github.com/example/rules', 'a'*40
        self.inv = {'schema':1,'enabled':False,'sources':[{'repository':repo,'commit':rev,'archive_sha256':'b'*64}], 'candidates':[{'kind':'yara','path':self.path,'sha256':self.hash,'commit':rev,'upstream_path':'a.yar','source':repo+'/blob/'+rev+'/a.yar','license':'test','rule_ids':['a','b'],'rule_count':2,'enabled':False}]}
        self.screen = {'schema':1,'default_activation':False,'real_malware_scans':0,'records':[{'kind':'yara','path':self.path,'sha256':self.hash,'enabled':False,'real_positive_validation':False,'status':'screened_only','elapsed_ms':2,'negative_controls':[{'sha256':'c'*64,'matching_rule_ids':[]}], 'synthetic_literal_witness':{'sha256':'d'*64,'matching_rule_ids':['a']}}]}

    def run_audit(self):
        return audit(self.root,self.inv,self.screen)

    def test_distinct_file_and_declaration_counts(self):
        result = self.run_audit()
        self.assertEqual(result['summary']['yara']['files'],1)
        self.assertEqual(result['summary']['yara']['declarations'],2)
        self.assertEqual(result['summary']['yara']['synthetic_positive_declarations'],1)
        self.assertEqual(result['summary']['yara']['admitted'],0)
        self.assertFalse(result['activation'])
        self.assertIn('no_synthetic_positive_observed',result['rules'][1]['blockers'])

    def test_screening_failure_retained(self):
        self.screen['records'][0].update(status='not_admitted',reason='timeout')
        r=self.run_audit()
        self.assertEqual(r['summary']['yara']['failed_declarations'],2)
        self.assertEqual(r['files'][0]['reason'],'timeout')

    def test_narrow_negative_hit_blocks(self):
        self.screen['records'][0]['negative_controls'][0]['matching_rule_ids']=['b']
        r=self.run_audit()
        self.assertIn('narrow_negative_control_hit',r['rules'][1]['blockers'])
        self.assertEqual(r['summary']['yara']['admitted'],0)

    def test_changed_bytes(self):
        (self.root/self.path).write_text('changed')
        with self.assertRaises(ValueError): self.run_audit()

    def test_wrong_digest(self):
        self.screen['records'][0]['sha256']='f'*64
        with self.assertRaises(ValueError): self.run_audit()

    def test_duplicate_inventory(self):
        self.inv['candidates'].append(copy.deepcopy(self.inv['candidates'][0]))
        with self.assertRaises(ValueError): self.run_audit()

    def test_duplicate_declarations(self):
        self.inv['candidates'][0]['rule_ids']=['a','a']
        with self.assertRaises(ValueError): self.run_audit()

    def test_duplicate_screening(self):
        self.screen['records'].append(copy.deepcopy(self.screen['records'][0]))
        with self.assertRaises(ValueError): self.run_audit()

    def test_missing_screening(self):
        self.screen['records']=[]
        with self.assertRaises(ValueError): self.run_audit()

    def test_extra_screening(self):
        row=copy.deepcopy(self.screen['records'][0]); row['path']='unlisted'
        self.screen['records'].append(row)
        with self.assertRaises(ValueError): self.run_audit()

    def test_unpinned_source(self):
        self.inv['candidates'][0]['source']='https://github.com/example/rules/blob/main/a.yar'
        with self.assertRaises(ValueError): self.run_audit()

    def test_traversal(self):
        self.inv['candidates'][0]['path']='quality/public_candidates/yara/../sigma/a.yar'
        with self.assertRaises(ValueError): self.run_audit()

    def test_invalid_timing(self):
        self.screen['records'][0]['elapsed_ms']=float('nan')
        with self.assertRaises(ValueError): self.run_audit()

    def test_unknown_match(self):
        self.screen['records'][0]['synthetic_literal_witness']['matching_rule_ids']=['unknown']
        with self.assertRaises(ValueError): self.run_audit()

    def test_repeated_negative_control(self):
        row=self.screen['records'][0]['negative_controls'][0]
        self.screen['records'][0]['negative_controls'].append(copy.deepcopy(row))
        with self.assertRaises(ValueError): self.run_audit()

    def test_enabled_rejected(self):
        self.inv['candidates'][0]['enabled']=True
        with self.assertRaises(ValueError): self.run_audit()

    def test_real_validation_claim_rejected(self):
        self.screen['records'][0]['real_positive_validation']=True
        with self.assertRaises(ValueError): self.run_audit()

    def test_sigma_witness(self):
        i=self.inv['candidates'][0]; s=self.screen['records'][0]
        p='quality/public_candidates/sigma/a.yml'; f=self.root/p; f.parent.mkdir(); f.write_bytes(b'title: fixture\nid: a\n')
        h=hashlib.sha256(f.read_bytes()).hexdigest()
        i.update(kind='sigma',path=p,sha256=h,rule_ids=['a'],rule_count=1)
        s.update(kind='sigma',path=p,sha256=h,wrong_event_control='not_observed',missing_field_control='field_incompatible',synthetic_selector_witnesses=[{'status':'matched'}],positive_witness_found=True)
        result=self.run_audit()
        self.assertEqual(result['summary']['sigma']['synthetic_positive_declarations'],1)
        self.assertEqual(result['rules'][0]['negative_control_count'],0)
        s['positive_witness_found']=False
        with self.assertRaises(ValueError): self.run_audit()

    def test_actual_inventory(self):
        root=Path(__file__).resolve().parents[2]
        inv=json.loads((root/'quality/public_candidates/INVENTORY.json').read_text(encoding='utf-8'))
        screen=json.loads((root/'quality/evidence/next_stage/public_screening.json').read_text(encoding='utf-8'))
        result=audit(root,inv,screen)
        self.assertEqual(result['summary']['yara']['declarations'],973)
        self.assertEqual(result['summary']['sigma']['declarations'],40)
        self.assertEqual(result['summary']['yara']['failed_declarations'],94)
        self.assertTrue(all(not r['admitted'] for r in result['rules']))


if __name__=='__main__': unittest.main()
