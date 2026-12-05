import os
import unittest
from fastapi.testclient import TestClient
from app.engine import MaskEngine
from app.main import app, sessions

class EngineTests(unittest.TestCase):
    def test_mask_restore_and_repeated_value(self):
        engine = MaskEngine()
        raw = 'Ad Soyad: Ayşe Örnek\nEposta: ayse.ornek@example.com\nAyşe Örnek mail ayse.ornek@example.com'
        masked, _ = engine.mask(raw, ['Ayşe Örnek'])
        self.assertNotIn('Ayşe Örnek', masked)
        self.assertNotIn('ayse.ornek@example.com', masked)
        self.assertEqual(masked.count(engine.reverse['Ayşe Örnek']), 2)
        self.assertEqual(engine.restore(masked)[0], raw)

    def test_no_cross_session_restore(self):
        a, b = MaskEngine(), MaskEngine()
        masked, _ = a.mask('a@example.com')
        text, count, unresolved = b.restore(masked)
        self.assertEqual(count, 0)
        self.assertEqual(text, masked)
        self.assertEqual(len(unresolved), 1)

    def test_overlap_masks_full_email(self):
        engine = MaskEngine()
        raw = 'Contact ada@example.com'
        masked, _ = engine.mask(raw, ['ada'])
        self.assertNotIn('example.com', masked)
        self.assertEqual(engine.restore(masked)[0], raw)

    def test_placeholder_injection_rejected(self):
        engine = MaskEngine()
        masked, _ = engine.mask('a@example.com')
        with self.assertRaises(ValueError):
            engine.mask(masked)

    def test_edited_ai_response_and_repeat(self):
        engine = MaskEngine()
        masked, _ = engine.mask('a@example.com')
        changed = 'Please contact ' + masked + ' or ' + masked
        self.assertEqual(engine.restore(changed), ('Please contact a@example.com or a@example.com', 2, []))

    def test_session_expiry_and_validation_privacy(self):
        os.environ['NEXTSHIELD_SERVICE_TOKEN'] = 'synthetic-0123456789-token-for-tests-abcdef'
        sessions.clear()
        client = TestClient(app)
        headers = {'Authorization': 'Bearer '+os.environ['NEXTSHIELD_SERVICE_TOKEN']}
        m = client.post('/api/v1/encode', headers=headers, json={'text':'a@example.com'}).json()
        sessions[m['session_id']].expires_at = 0
        self.assertEqual(client.post('/api/v1/decode', headers=headers, json={'text':m['masked_text'], 'session_id':m['session_id'], 'restore_key':m['restore_key']}).status_code, 404)
        secret = 'sensitive@example.invalid'
        bad = client.post('/api/v1/encode', headers=headers, json={'text':secret*1000})
        self.assertEqual(bad.status_code,422)
        self.assertNotIn(secret,bad.text)

    def test_ui_and_legacy_aliases(self):
        os.environ['NEXTSHIELD_SERVICE_TOKEN'] = 'synthetic-0123456789-token-for-tests-abcdef'
        sessions.clear()
        client = TestClient(app)
        self.assertEqual(client.get('/').status_code,200)
        js = client.get('/static/app.js')
        self.assertIn('/api/v1/encode',js.text)
        self.assertIn('/api/v1/decode',js.text)
        headers = {'Authorization': 'Bearer '+os.environ['NEXTSHIELD_SERVICE_TOKEN']}
        m=client.post('/api/v1/mask',headers=headers,json={'text':'a@example.com'}).json()
        d=client.post('/api/v1/restore',headers=headers,json={'text':m['masked_text'],'session_id':m['session_id'],'restore_key':m['restore_key']})
        self.assertEqual(d.json()['text'],'a@example.com')

    def test_api_authorization_and_explicit_delete(self):
        os.environ['NEXTSHIELD_SERVICE_TOKEN'] = 'synthetic-0123456789-token-for-tests-abcdef'
        sessions.clear()
        client = TestClient(app)
        self.assertEqual(client.post('/api/v1/encode', json={'text':'a@example.com'}).status_code, 401)
        headers={'Authorization':'Bearer '+os.environ['NEXTSHIELD_SERVICE_TOKEN']}
        m=client.post('/api/v1/encode', headers=headers, json={'text':'a@example.com'}).json()
        self.assertNotIn('a@example.com', m['masked_text'])
        self.assertTrue(m['review_required'])
        base={'session_id':m['session_id'],'restore_key':m['restore_key']}
        restored=client.post('/api/v1/decode',headers=headers,json={**base,'text':m['masked_text']}).json()
        self.assertEqual(restored['text'],'a@example.com')
        denied=client.post('/api/v1/decode',headers=headers,json={**base,'restore_key':'wrong','text':m['masked_text']})
        self.assertEqual(denied.status_code,404)
        deleted=client.delete('/api/v1/sessions/'+m['session_id'],headers={**headers,'X-NextShield-Session-Key':m['restore_key']})
        self.assertEqual(deleted.status_code,200)
        self.assertEqual(client.post('/api/v1/decode',headers=headers,json={**base,'text':m['masked_text']}).status_code,404)

if __name__=='__main__':unittest.main()

