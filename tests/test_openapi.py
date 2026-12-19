"""Public Swagger contract, checked without contacting an S3 endpoint."""
import tempfile
import unittest
from cloud_audit.api import create_app, ScanRequest, Comparison


class OpenApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as state:
            cls.schema = create_app(dict(CLOUD_AUDIT_STATE_DIR=state,
                CLOUD_AUDIT_API_KEY='test-key-' * 5, CLOUD_AUDIT_ALLOWED_BUCKETS='private-name')).openapi()

    def test_operations_document_security_inputs_and_results(self):
        self.assertEqual(len(self.schema['paths']), 10)
        self.assertNotIn('private-name', str(self.schema))
        self.assertNotIn('test-key-', str(self.schema))
        for path, methods in self.schema['paths'].items():
            for operation in methods.values():
                with self.subTest(path=path):
                    self.assertRegex(operation['summary'], '[А-Яа-я]')
                    self.assertTrue(operation['description'])
                    self.assertEqual(len(operation['tags']), 1)
                    responses = operation['responses']
                    self.assertEqual(path != '/health', '401' in responses)
                    if path != '/health':
                        self.assertEqual(len(operation['security']), 2)
                    for param in operation.get('parameters', []):
                        self.assertTrue(param['description'])
                        self.assertIn('example', param['schema'])
                    for code, response in responses.items():
                        self.assertTrue(response['description'])
                        media = next(iter(response['content'].values()))
                        self.assertTrue(media['schema'])
                        if code != '200':
                            self.assertEqual(media['schema']['$ref'], '#/components/schemas/ApiError')
                            self.assertTrue(media['example']['detail'])

    def test_examples_are_valid_and_describe_both_modes(self):
        for path, model in [('/scans', ScanRequest), ('/reports/compare', Comparison)]:
            method = self.schema['paths'][path]['post']
            media = method['requestBody']['content']['application/json']
            examples = [model.model_validate(item['value']) for item in media['examples'].values()]
            if path == '/scans':
                self.assertEqual({bool(item.credentials) for item in examples}, {True, False})
                self.assertEqual(set(method['responses']), {'200','401','403','422','429','500'})
        for name in ('ScanRequest','Credentials','Comparison'):
            for field in self.schema['components']['schemas'][name]['properties'].values():
                self.assertTrue(field['description'])
        for field in self.schema['components']['schemas']['Credentials']['properties'].values():
            self.assertTrue(field['writeOnly'])

    def test_http_fields_and_markdown_are_documented(self):
        schemas = self.schema['components']['schemas']
        for model, fields in [('ScanResponse', ['summary','incomplete']), ('BucketResponse', ['advice','internal_report_id']),
                              ('ReportFinding', ['advice']), ('ReportComparison', ['changes']), ('HistoryPage', ['entries'])]:
            for field in fields:
                self.assertIn(field, schemas[model]['properties'])
        markdown = self.schema['paths']['/reports/{report_id}/markdown']['get']['responses']['200']
        self.assertEqual(list(markdown['content']), ['text/plain'])

    def test_examples_are_linked_and_error_media_are_json(self):
        paths = self.schema['paths']
        for route in ('/scans', '/scans/{scan_id}', '/reports/{report_id}', '/reports/compare'):
            op = next(iter(paths[route].values()))
            example = op['responses']['200']['content']['application/json']['example']
            self.assertTrue(example)
        for code, response in paths['/reports/{report_id}/markdown']['get']['responses'].items():
            if code != '200':
                self.assertEqual(list(response['content']), ['application/json'])
        self.assertIn('incomplete', self.schema['components']['schemas']['ScanResponse']['required'])
