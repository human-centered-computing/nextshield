import os, time, unittest
from unittest.mock import patch
from types import SimpleNamespace
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from app.main import app, sessions

class IdentityTests(unittest.TestCase):
    def setUp(self):
        sessions.clear()
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.env = patch.dict(os.environ, {'NEXTSHIELD_ISSUER':'https://identity.example/realms/test', 'NEXTSHIELD_JWKS_URL':'https://identity.example/jwks','NEXTSHIELD_INSTITUTION_ID':'test','NEXTSHIELD_SERVICE_TOKEN':'s'*40})
        self.env.start(); self.addCleanup(self.env.stop)
        self.jwks = patch('app.auth.jwks'); self.mock = self.jwks.start(); self.addCleanup(self.jwks.stop)
        self.mock.return_value.get_signing_key_from_jwt.return_value = SimpleNamespace(key=self.key.public_key())
        self.client = TestClient(app)
    def headers(self, sub='alice', **changes):
        claims={'iss':'https://identity.example/realms/test','aud':'nextshield-api','iat':int(time.time()),'exp':int(time.time())+60,'sub':sub,'institution_id':'test','realm_access':{'roles':['nextshield.view']},**changes}
        return {'Authorization':'Bearer '+jwt.encode(claims,self.key,algorithm='RS256')}
    def test_identity_scope_and_expiry(self):
        for changes, status in [({'aud':'other'},401),({'iss':'other'},401),({'exp':1},401),({'institution_id':'other'},403),({'realm_access':{'roles':[]}},403)]:
            self.assertEqual(self.client.post('/api/v1/encode',headers=self.headers(**changes),json={'text':'a@example.invalid'}).status_code,status)
    def test_owner_binding_even_with_stolen_session_capability(self):
        m=self.client.post('/api/v1/encode',headers=self.headers(),json={'text':'a@example.invalid'}).json()
        body={k:m[k] for k in ['session_id','restore_key']};body['text']=m['masked_text']
        for headers in [self.headers('bob'),{'Authorization':'Bearer '+'s'*40}]:
            self.assertEqual(self.client.post('/api/v1/decode',headers=headers,json=body).status_code,404)
            self.assertEqual(self.client.delete('/api/v1/sessions/'+m['session_id'],headers={**headers,'X-NextShield-Session-Key':m['restore_key']}).status_code,404)
        self.assertEqual(self.client.post('/api/v1/decode',headers=self.headers(),json=body).json()['text'],'a@example.invalid')
        self.assertEqual(self.client.delete('/api/v1/sessions/'+m['session_id'],headers={**self.headers(),'X-NextShield-Session-Key':m['restore_key']}).status_code,200)

    def test_dictionary_is_private_to_browser_owner(self):
        m=self.client.post('/api/v1/encode',headers=self.headers(),json={'text':'a@example.invalid'}).json()
        path='/api/v1/sessions/'+m['session_id']+'/dictionary'
        def h(user):return {**self.headers(user),'X-NextShield-Session-Key':m['restore_key']}
        response=self.client.get(path,headers=h('alice'))
        self.assertEqual(response.json()['entries'][0]['value'],'a@example.invalid')
        self.assertEqual(response.headers['cache-control'],'no-store')
        self.assertEqual(self.client.get(path,headers=h('bob')).status_code,404)
        self.assertEqual(self.client.get(path,headers={**h('alice'),'Authorization':'Bearer '+'s'*40}).status_code,403)
