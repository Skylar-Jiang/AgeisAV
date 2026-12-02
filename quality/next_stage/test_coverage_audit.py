import json
from pathlib import Path
import unittest
from coverage_audit import audit, catalog

ROOT=Path(__file__).resolve().parents[2]

class CoverageAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.result=audit(ROOT)

    def test_roster_not_complete(self):
        self.assertEqual(self.result['known_samples'],18)
        self.assertFalse(self.result['teacher_scope_complete'])
        self.assertEqual(self.result['real_verified_samples'],0)

    def test_rule_sets(self):
        self.assertEqual(self.result['static_rule_catalog'],20)
        self.assertEqual(self.result['behavior_rule_catalog'],27)
        self.assertEqual(self.result['static_associated_unique'],20)
        self.assertEqual(self.result['behavior_associated_unique'],27)
        self.assertEqual(self.result['issues'],[])

    def test_missing_static(self):
        self.assertEqual(set(self.result['static_missing']),{'Lab03-03.exe','Lab03-04.exe'})
        self.assertIn('2-hrtg',self.result['nonidentity_static_missing'])

    def test_identity_not_behavior(self):
        self.assertEqual(set(self.result['behavior_missing']),{'Lab07-02.exe','Lab07-03.dll'})
        self.assertIn('Lab01-01.dll',self.result['nonidentity_behavior_missing'])
        self.assertIn('2-hrtg',self.result['nonidentity_behavior_missing'])

    def test_historical_image_not_live_validation(self):
        self.assertEqual(self.result['historical_identity_images_verified'],4)
        self.assertEqual(self.result['new_scans'],0)
        self.assertTrue(all(not r['real_verified'] for r in self.result['rows']))

    def test_admission_catalog_reconciled(self):
        _,sigma=catalog(ROOT)
        data=json.loads((ROOT/'quality/RULE_ADMISSION.json').read_text(encoding='utf-8'))
        self.assertEqual(set(sigma),{r['id'] for r in data['course_sigma']})
        self.assertFalse(data['default_activation'])

if __name__=='__main__': unittest.main()
