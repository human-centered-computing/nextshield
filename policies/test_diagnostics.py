import json
import unittest

from verify_diagnostics import PolicyError, SOURCE, load_policy, project


class DiagnosticsPolicyTest(unittest.TestCase):
    def setUp(self):
        self.raw = SOURCE.read_bytes()
        self.catalog = load_policy(self.raw)
        self.code = "DIRECTORY_NOT_CONFIGURED"

    def test_projects_only_registered_constant_fields(self):
        self.assertEqual(
            project(self.catalog, "nextvoice", self.code, "0.1.0-SNAPSHOT"),
            {"module": "nextvoice", "code": self.code, "severity": "WARN",
             "component": "nextvoice.nextorg.routing-directory",
             "message": "NextOrg connection settings are incomplete.",
             "dependency": "nextorg", "httpStatus": 503, "moduleVersion": "0.1.0-SNAPSHOT"},
        )
        self.assertEqual(len(self.catalog), 7)
        for code in ("OWNER_SESSION_UNAVAILABLE", "OWNER_DIRECTORY_UNAVAILABLE"):
            with self.subTest(code=code):
                event = project(self.catalog, "nextvoice", code)
                self.assertEqual(event["dependency"], "nextid")
                self.assertEqual(event["component"], "nextvoice.nextid.closure-identity")
                self.assertEqual(event["severity"], "ERROR")
                self.assertEqual(event["httpStatus"], 503)

    def test_invalid_versions_are_omitted_not_transformed(self):
        for version in (None, "demo@example.invalid", "0.1.0-build/private", " v1.2.3 ", "123456.2.3"):
            with self.subTest(version=version):
                self.assertNotIn("moduleVersion", project(self.catalog, "nextvoice", self.code, version))

    def test_unregistered_codes_and_cross_module_claims_are_rejected(self):
        for module, code in (("nextorg", self.code), ("nextvoice", "UNREGISTERED"),
                             ("nextvoice", "fixture@example.invalid"),
                             ("nextvoice", self.code + "\n"), ("NextVoice", self.code)):
            with self.subTest(module=module, code=code):
                with self.assertRaisesRegex(PolicyError, "^Diagnostic event not allowed$"):
                    project(self.catalog, module, code)

    def test_policy_rejects_unknown_fields_duplicates_and_boolean_schema(self):
        for change in (lambda data: data["events"][0].update(username="synthetic"),
                       lambda data: data["events"].append(data["events"][0].copy()),
                       lambda data: data.update(schemaVersion=True),
                       lambda data: data["events"][0].update(severity=[])):
            with self.subTest(change=change):
                data = json.loads(self.raw)
                change(data)
                with self.assertRaisesRegex(PolicyError, "^Invalid diagnostic policy$"):
                    load_policy(json.dumps(data).encode())
        with self.assertRaises(PolicyError):
            load_policy(self.raw.replace(b'"schemaVersion": 1', b'"schemaVersion": 1, "schemaVersion": 1'))

    def test_policy_cannot_be_modified_by_consumers(self):
        with self.assertRaises(TypeError):
            self.catalog["nextvoice", self.code] = None


if __name__ == "__main__":
    unittest.main()
