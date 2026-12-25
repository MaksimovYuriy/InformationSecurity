"""HTTP contract exercised against isolated real storage and synthetic S3 responses."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from audit_fixtures import configured_client
from cloud_audit.api import create_app
from cloud_audit.models.scanning import ExternalResult, ObjectDiscovery, ProbeResult
from cloud_audit.providers.s3 import S3Provider


class ApiTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.env = dict(CLOUD_AUDIT_API_KEY='x'*40, CLOUD_AUDIT_ALLOWED_BUCKETS='lab',
                        CLOUD_AUDIT_STATE_DIR=directory.name, AWS_ACCESS_KEY_ID='ambient')
        self.client = TestClient(create_app(self.env))
        self.addCleanup(self.client.close)
        self.client.headers['X-API-Key'] = 'x'*40
        self.body = {'buckets': ['lab']}
        self.keys = {'access_key_id': 'synthetic-access', 'secret_access_key': 'synthetic-secret'}

    def test_auth_and_swagger(self):
        self.assertEqual(self.client.get('/buckets').json(), ['lab'])
        self.assertEqual(len(self.client.get('/rules').json()), 8)
        del self.client.headers['X-API-Key']
        self.assertEqual(self.client.get('/health').json()['status'], 'ok')
        self.assertIn('swagger-ui-bundle.js', self.client.get('/docs').text)
        schema = self.client.get('/openapi.json').json()
        self.assertTrue(schema['paths']['/scans']['post']['security'])
        self.assertEqual(self.client.get('/history').status_code, 401)
        self.assertEqual(self.client.post('/scans', json=self.body, headers={'X-API-Key':'bad'}).status_code, 401)
        for key in ('CLOUD_AUDIT_API_KEY', 'CLOUD_AUDIT_ALLOWED_BUCKETS'):
            with self.assertRaises(ValueError):
                create_app(dict(self.env, **{key:''}))

    def test_reject_scope_and_redact(self):
        for extra in [dict(credentials=self.keys, external_only=True), dict(endpoint='synthetic-secret'),
                      dict(credentials={'secret_access_key':'synthetic-secret'}), dict(external_only=False),
                      dict(max_objects=21), dict(allow_mutations=True), dict(buckets=['lab','lab'])]:
            response = self.client.post('/scans', json=self.body | extra)
            self.assertEqual(response.status_code, 422)
            self.assertNotIn('synthetic-secret', response.text)
        self.assertEqual(self.client.post('/scans', json={'buckets':['other']}).status_code, 403)

    @patch('cloud_audit.api.S3Provider.from_settings')
    @patch('cloud_audit.api.ExternalInspector.from_settings')
    def test_both_modes_history_and_compare(self, external, signed):
        inspector = external.return_value
        inspector.namespace = 'https://hb.ru-msk.vkcloud-storage.ru'
        stamp = '2026-01-15T10:00:00+00:00'
        probes = (ProbeResult('list', None, 'denied', 403, stamp),
                  ProbeResult('write', None, 'not_tested', None, stamp, reason='mutation_not_enabled'),
                  ProbeResult('delete', None, 'not_tested', None, stamp, reason='mutation_not_enabled'))
        inspector.inspect.return_value = ExternalResult(probes, ObjectDiscovery((), 'failed', 'anonymous', 20))
        inspector.read_objects.return_value = ()
        run = self.client.post('/scans', json=self.body).json()
        signed.assert_not_called()
        self.assertFalse(run['authenticated'])
        bucket = run['buckets'][0]
        self.assertEqual([f['rule_id'] for f in bucket['external_findings']], ['anonymous-list', 'anonymous-read'])
        self.assertEqual([p['operation'] for p in bucket['external']['probes']], ['list'])
        self.assertTrue(run['incomplete'])
        self.assertFalse(inspector.inspect.call_args.args[0].allow_mutations)
        self.assertEqual(self.client.get('/scans/'+run['id']).json(), run)
        client = configured_client()
        client.list_objects_v2.return_value = {'Contents': [], 'IsTruncated': False}
        signed.return_value = S3Provider(client, namespace=inspector.namespace)
        ids = []
        for _ in range(2):
            response = self.client.post('/scans', json=self.body | dict(credentials=self.keys))
            self.assertNotIn('synthetic-', response.text)
            self.assertTrue(response.json()['authenticated'])
            rid = response.json()['buckets'][0]['internal_report_id']
            ids.append(rid)
            self.assertEqual(len(self.client.get('/reports/'+rid).json()['results']), 8)
            bucket = response.json()['buckets'][0]
            self.assertEqual([f['rule_id'] for f in bucket['external_findings']], ['anonymous-list', 'anonymous-read'])
            self.assertIn('bucket-versioning-enabled', [a['rule_id'] for a in bucket['advice']])
            self.assertEqual(self.client.get('/scans/'+response.json()['id']).json(), response.json())
            report = self.client.get('/reports/'+rid).json()
            self.assertTrue({'anonymous-write', 'anonymous-delete'} <= {f['rule_id'] for f in report['results']})
            self.assertTrue(report['results'][0]['advice']['fix'])
            self.assertIn('Проверены только выбранные правила.', report['limitations_ru'])
            self.assertTrue(all(f['explanation_ru'] for f in report['results']))
            md = self.client.get('/reports/'+rid+'/markdown').text
            self.assertIn('Как исправить', md)
            self.assertIn('Отчёт об аудите', md)
            self.assertIn('Сохранение версий объектов', md)
            self.assertNotIn('Recommendation:', md)
            self.assertNotIn('only_selected_rules_evaluated', md)
            self.assertEqual(self.client.get('/reports/'+rid+'/markdown').status_code, 200)
        self.assertEqual(signed.call_args.args[0].access_key, self.keys['access_key_id'])
        self.assertEqual(self.client.get('/history').json()['total'], 2)
        result = self.client.post('/reports/compare', json=dict(before_id=ids[0], after_id=ids[1]))
        self.assertIn('changes', result.json())
        for path in self.root.rglob('*'):
            if path.is_file():
                self.assertNotIn(b'synthetic-', path.read_bytes())

    def test_api_environment_file_only(self):
        from os import chdir
        directory = Path.cwd()
        self.addCleanup(chdir, directory)
        chdir(self.root)
        Path('.env').write_text('CLOUD_AUDIT_ALLOWED_BUCKETS=wrong')
        Path('.env.api').write_text('CLOUD_AUDIT_ALLOWED_BUCKETS=lab\nCLOUD_AUDIT_API_KEY='+'y'*40)
        with patch.dict('os.environ', {}, clear=True), TestClient(create_app()) as client:
            self.assertEqual(client.get('/buckets', headers={'X-API-Key':'y'*40}).json(), ['lab'])

    @patch('cloud_audit.api.ExternalInspector.from_settings')
    def test_busy_and_error_release(self, external):
        def fail(*args):
            self.assertEqual(self.client.post('/scans', json=self.body).status_code, 429)
            raise RuntimeError('private-details')
        external.side_effect = fail
        for _ in range(2):
            result = self.client.post('/scans', json=self.body)
            self.assertEqual(result.status_code, 500)
            self.assertNotIn('private-details', result.text)

    def test_bearer_and_protected_routes(self):
        del self.client.headers['X-API-Key']
        for route in ('/providers', '/history', '/buckets', '/rules', '/scans/test', '/reports/test'):
            self.assertEqual(self.client.get(route).status_code, 401)
        self.client.headers['Authorization'] = 'Bearer ' + 'x'*40
        self.assertEqual(self.client.get('/providers').json()[0]['provider'], 'vk_cloud')
        self.assertEqual(self.client.get('/buckets', headers={'X-API-Key':'bad'}).status_code, 401)
        self.assertEqual(self.client.get('/rules', headers={'Authorization':'Bearer bad'}).status_code, 401)

    @patch('cloud_audit.api.S3Provider.from_settings')
    @patch('cloud_audit.api.ExternalInspector.from_settings')
    def test_scoped_s3_profiles(self, external, signed):
        import json
        endpoint = 'https://storage.example.org'
        profiles = {'lab_s3': {'endpoint': endpoint, 'region':'zone-1', 'buckets':['second'],
                               'addressing_style':'virtual'}}
        inspector = external.return_value
        inspector.namespace = endpoint
        inspector.inspect.return_value = ExternalResult((), ObjectDiscovery((), 'complete', 'anonymous', 20))
        inspector.read_objects.return_value = ()
        sdk = configured_client()
        sdk.list_objects_v2.return_value = {'Contents': [], 'IsTruncated': False}
        signed.return_value = S3Provider(sdk, namespace=endpoint)
        with TestClient(create_app(self.env | {'CLOUD_AUDIT_S3_PROFILES':json.dumps(profiles)}),
                        headers={'X-API-Key':'x'*40}) as client:
            self.assertEqual(client.get('/buckets?provider=lab_s3').json(), ['second'])
            body = {'provider':'lab_s3', 'buckets':['second']}
            for extra in ({'provider':'unknown'}, {'buckets':['lab']}, {'provider':'vk_cloud'}):
                self.assertEqual(client.post('/scans', json=body | extra).status_code, 403)
            self.assertEqual(client.post('/scans', json=body | {'region':'wrong'}).status_code, 422)
            external.assert_not_called()
            self.assertEqual(client.post('/scans', json=body).json()['namespace'], endpoint)
            signed.assert_not_called()
            result = client.post('/scans', json=body | {'credentials':self.keys}).json()
            for factory in (external, signed):
                config = factory.call_args.args[0]
                self.assertEqual((config.endpoint_url, config.region, config.addressing_style),
                                 (endpoint, 'zone-1', 'virtual'))
            rid = result['buckets'][0]['internal_report_id']
            self.assertEqual(client.get('/reports/'+rid).json()['resource_namespace'], endpoint)

    def test_invalid_profiles_fail_closed(self):
        import json
        profile = dict(endpoint='https://storage.example.org', region='zone-1', buckets=['lab'])
        for extra in (dict(endpoint='http://example.org'), dict(endpoint='https://user@example.org'),
                      dict(endpoint='https://example.org/path'), dict(buckets=[]), dict(secret='bad'),
                      dict(region=''), dict(addressing_style='invalid')):
            with self.assertRaises(ValueError):
                create_app(self.env | {'CLOUD_AUDIT_S3_PROFILES':json.dumps({'custom':profile | extra})})
