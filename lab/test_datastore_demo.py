import unittest
from datastore_demo import FINDINGS, create_payload, exact_key, redact, analyse

class TestDatastoreLab(unittest.TestCase):
    def test_three_findings(self):
        self.assertEqual(len(FINDINGS), 3)
    def test_original_keys_unique(self):
        self.assertEqual(len({exact_key(f) for f in FINDINGS}), 3)
    def test_redacted_keys_collapse(self):
        self.assertEqual(len({exact_key(redact(f)) for f in FINDINGS}), 2)
    def test_ids_unchanged_by_redaction(self):
        self.assertEqual([f['finding_id'] for f in FINDINGS], [redact(f)['finding_id'] for f in FINDINGS])
    def test_no_raw_path_in_redacted_payload(self):
        for f in FINDINGS:
            self.assertNotIn(f['file'], str(redact(f)))
    def test_no_raw_message_in_redacted_payload(self):
        for f in FINDINGS:
            self.assertNotIn(f['message'], str(redact(f)))
    def test_code_urls_redacted(self):
        self.assertTrue(all(redact(f)['code_url'] is None for f in FINDINGS))
    def test_line_numbers_redacted(self):
        self.assertTrue(all(redact(f)['line'] == 0 for f in FINDINGS))
    def test_viewer_payload_requests_org_grant(self):
        self.assertEqual(create_payload('a', 'viewer')['data']['attributes']['org_access'], 'viewer')
    def test_omission_stays_absent(self):
        self.assertNotIn('org_access', create_payload('b')['data']['attributes'])
    def test_valid_org_roles(self):
        for role in ('viewer','contributor','manager'):
            self.assertEqual(create_payload('n', role)['data']['attributes']['org_access'], role)
    def test_bad_org_role_fails(self):
        with self.assertRaises(ValueError): create_payload('a', 'none')
    def test_primary_key_is_declared(self):
        self.assertEqual(create_payload('a')['data']['attributes']['primary_column_name'], 'finding_id')
    def test_analysis_reports_collision(self):
        self.assertTrue(analyse()['premature_redaction_collision'])
    def test_analysis_no_sensitive_fields(self):
        self.assertEqual(analyse()['sensitive_fields_in_redacted_output'], 0)

if __name__ == '__main__':
    unittest.main()
