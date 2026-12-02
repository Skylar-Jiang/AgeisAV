"""Inert tampering fixtures: audit evidence, never activate or scan rules."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from audit_support import bounded, read_json, within, yara_declarations
from admission_audit import audit as admission
from coverage_audit import audit as coverage
import test_admission_audit as fixtures

ROOT = Path(__file__).resolve().parents[2]


class SourceBindingTests(unittest.TestCase):
    def setUp(self):
        self.case = fixtures.AdmissionAuditTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.root, self.inv, self.screen = self.case.root, self.case.inv, self.case.screen

    def run_audit(self):
        return admission(self.root, self.inv, self.screen)

    def rewrite(self, source):
        data = source.encode()
        (self.root / self.case.path).write_bytes(data)
        h = hashlib.sha256(data).hexdigest()
        self.inv['candidates'][0]['sha256'] = h
        self.screen['records'][0]['sha256'] = h

    def test_fabricated_metadata_and_witness_rejected(self):
        self.inv['candidates'][0]['rule_ids'][1] = 'invented'
        self.screen['records'][0]['synthetic_literal_witness']['matching_rule_ids'] = ['invented']
        with self.assertRaisesRegex(ValueError, 'Source declaration mismatch'):
            self.run_audit()

    def test_commented_declaration_rejected(self):
        self.rewrite('rule a {condition:false} /* rule b {condition:false} */')
        with self.assertRaisesRegex(ValueError, 'Source declaration mismatch'):
            self.run_audit()

    def test_extra_actual_declaration_rejected(self):
        self.rewrite('rule a {condition:false} rule b {condition:false} rule extra {condition:false}')
        with self.assertRaisesRegex(ValueError, 'Source declaration mismatch'):
            self.run_audit()

    def test_private_helper_not_detection(self):
        self.rewrite('rule a {condition:false} private rule b {condition:false}')
        with self.assertRaisesRegex(ValueError, 'Source declaration mismatch'):
            self.run_audit()
        row = self.inv['candidates'][0]
        row.update(rule_ids=['a'], rule_count=1, helper_ids=['b'])
        result = self.run_audit()
        self.assertEqual(result['summary']['yara']['declarations'], 1)
        self.assertTrue(result['source_declarations_verified'])

    def test_fabricated_helper_rejected(self):
        self.inv['candidates'][0]['helper_ids'] = ['invented']
        with self.assertRaisesRegex(ValueError, 'Source declaration mismatch'):
            self.run_audit()

    def test_sigma_wrong_source_id_rejected(self):
        row, screen = self.inv['candidates'][0], self.screen['records'][0]
        p = 'quality/public_candidates/sigma/a.yml'
        f = self.root / p
        f.parent.mkdir()
        f.write_bytes(b'title: fixture\nid: actual\n')
        h = hashlib.sha256(f.read_bytes()).hexdigest()
        row.update(kind='sigma', path=p, sha256=h, rule_ids=['invented'], rule_count=1)
        screen.update(kind='sigma', path=p, sha256=h)
        with self.assertRaisesRegex(ValueError, 'Source declaration mismatch'):
            self.run_audit()

    def test_no_negative_control_not_success(self):
        self.screen['records'][0]['negative_controls'] = []
        result = self.run_audit()
        self.assertTrue(all('missing_recorded_negative_controls' in r['blockers'] for r in result['rules']))
        self.assertFalse(result['activation'])

    def test_upstream_traversal_rejected(self):
        self.inv['candidates'][0]['upstream_path'] = '../a.yar'
        with self.assertRaisesRegex(ValueError, 'Unsafe upstream path'):
            self.run_audit()


class LexicalAndBudgetTests(unittest.TestCase):
    def test_comments_strings_regex_do_not_declare(self):
        source = br'''// rule fake { }
/* rule fake2 { } */
rule real { strings: $s = "rule fake3 { }" $r = /[{}]rule fake4\// condition: false }
private global rule helper {condition:false}'''
        self.assertEqual(yara_declarations(source), (['real'], ['helper']))

    def test_escaped_quote_and_division(self):
        source = br'''rule real {strings: $s="\" rule fake {" condition: 8 / 2 > 1}'''
        self.assertEqual(yara_declarations(source), (['real'], []))

    def test_duplicate_helper_public_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            yara_declarations(b'rule a {condition:false} private rule a {condition:false}')

    def test_unclosed_literal_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Unclosed'):
            yara_declarations(b'rule a {strings:$s="unfinished')

    def test_unclosed_comment_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Unclosed'):
            yara_declarations(b'/* rule a {condition:false}')

    def test_read_budget(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'bounded'
            p.write_bytes(b'12345')
            with self.assertRaisesRegex(ValueError, 'budget'):
                bounded(p, 4)

    def test_nonfinite_and_duplicate_json_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'data.json'
            for data in ['{"a":NaN}', '{"a":1,"a":2}']:
                p.write_text(data)
                with self.assertRaises(ValueError):
                    read_json(p)

    def test_path_escape_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ['../outside', 'C:/Windows/win.ini', '/absolute', 'a\\b']:
                with self.assertRaises(ValueError):
                    within(Path(d), name)


class CoverageBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for rel in ['rules/yara/course', 'rules/yara/report_candidates',
                    'rules/sigma/course', 'rules/sigma/report_candidates',
                    'quality/evidence/report_identities']:
            shutil.copytree(ROOT / rel, self.root / rel)
        for rel in ['DETECTION_COVERAGE.json', 'quality/COURSE_SCOPE.json',
                    'quality/evidence/next_stage/benign_pilot/audit.json']:
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, p)

    def change(self, rel, mutate):
        p = self.root / rel
        data = read_json(p)
        mutate(data)
        p.write_text(json.dumps(data), encoding='utf-8')

    def test_relative_root_supported(self):
        previous=Path.cwd()
        try:
            os.chdir(self.root)
            self.assertEqual(coverage(Path('.'))['known_samples'],18)
        finally:
            os.chdir(previous)

    def test_missing_yara_file_rejected(self):
        (self.root / 'rules/yara/course/lab01.yar').unlink()
        with self.assertRaisesRegex(ValueError, 'metadata/source'):
            coverage(self.root)

    def test_commented_course_rule_rejected(self):
        p = self.root / 'rules/yara/course/lab01.yar'
        p.write_text('/*' + p.read_text(encoding='utf-8') + '*/', encoding='utf-8')
        with self.assertRaises(ValueError):
            coverage(self.root)

    def test_unknown_kind_rejected(self):
        self.change('rules/yara/course/metadata.json', lambda d: d[0].update(rule_kind='success'))
        with self.assertRaisesRegex(ValueError, 'classification'):
            coverage(self.root)

    def test_identity_hash_mismatch_rejected(self):
        self.change('quality/evidence/report_identities/IDENTITIES.json', lambda d: d['identities'][0].update(sha256='a'*64))
        with self.assertRaisesRegex(ValueError, 'identity/coverage'):
            coverage(self.root)

    def test_identity_size_mismatch_rejected(self):
        self.change('DETECTION_COVERAGE.json', lambda d: d['samples'][1].update(size_bytes=1))
        with self.assertRaisesRegex(ValueError, 'identity/coverage'):
            coverage(self.root)

    def test_wrong_selector_with_valid_manifest_digest_rejected(self):
        p = self.root / 'rules/sigma/report_candidates/identity_lab01_01_dll.yml'
        text = p.read_text(encoding='utf-8').replace('f50e42c8dfaab649bde0398867e930b86c2a599e8db83b8260393082268f2dba', 'a'*64)
        p.write_text(text, encoding='utf-8')
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        self.change('rules/sigma/report_candidates/manifest.json', lambda d: next(r for r in d['rules'] if r['file']==p.name).update(sha256=h))
        with self.assertRaisesRegex(ValueError, 'selector mismatch'):
            coverage(self.root)

    def test_pilot_escape_rejected(self):
        self.change('DETECTION_COVERAGE.json', lambda d: d['benign'].update(evidence='../outside.json'))
        with self.assertRaisesRegex(ValueError, 'Unsafe evidence'):
            coverage(self.root)

    def test_pilot_wrong_content_rejected(self):
        (self.root / 'quality/evidence/next_stage/benign_pilot/audit.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'pilot evidence'):
            coverage(self.root)

    def test_missing_identity_evidence_rejected(self):
        self.change('quality/evidence/report_identities/IDENTITIES.json', lambda d: d['identities'].pop())
        with self.assertRaisesRegex(ValueError, 'Missing identity'):
            coverage(self.root)


if __name__ == '__main__':
    unittest.main()
