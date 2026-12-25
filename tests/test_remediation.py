"""Russian remediation guidance for scan summaries and individual findings."""
import unittest
from cloud_audit.rules.registry import default_rules
from cloud_audit.reports.remediation import advice_for, bucket_advice


class RemediationTests(unittest.TestCase):
    def test_only_findings_get_actionable_advice(self):
        for rule in default_rules():
            for status in ('confirmed_violation', 'potential_risk'):
                advice = advice_for(rule.id, status)
                for field in ('problem', 'fix', 'verify'):
                    self.assertRegex(advice[field], '[а-я]')
            for status in ('passed', 'insufficient_data', 'not_applicable'):
                self.assertIsNone(advice_for(rule.id, status))
        self.assertIn('не подтверждён', advice_for('anonymous-read', 'potential_risk')['problem'])

    def test_confirmed_read_keeps_only_successful_targets(self):
        finding = dict(rule_id='anonymous-read', status='confirmed_violation')
        row = dict(external_findings=[finding], external={'probes': [
            dict(operation='read', target='a', outcome='allowed'),
            dict(operation='read', target='b', outcome='denied')]})
        results = bucket_advice(row, [dict(finding, status='potential_risk')])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['status'], 'confirmed_violation')
        self.assertEqual(results[0]['objects'], ['a'])

    def test_russian_evidence_distinguishes_collected_response_from_access(self):
        from cloud_audit.reports.russian import describe_report
        evidence = [dict(field='anonymous_read:folder/item', source='anonymous_get_object',
                         observation_status='available', value='{"outcome":"denied","http_status":403}')]
        data = dict(limitations=[], results=[dict(rule_id='anonymous-read', status='passed', evidence=evidence)])
        result = describe_report(data)['results'][0]
        self.assertEqual(result['evidence_ru'], [
            {'source': 'Анонимное чтение · folder/item', 'result': 'Доступ запрещён · HTTP 403'}])
