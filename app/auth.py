"""Trusted NextAI token or scoped NextID user authentication."""
from functools import lru_cache
import hmac
import os
import jwt
from fastapi import Header, HTTPException

@lru_cache(maxsize=4)
def jwks(url):
    return jwt.PyJWKClient(url, timeout=5)

def authenticate(authorization: str = Header(default='')) -> str:
    token = authorization[7:] if authorization.startswith('Bearer ') else ''
    expected = os.environ.get('NEXTSHIELD_SERVICE_TOKEN', '')
    if len(expected) >= 32 and hmac.compare_digest(expected.encode(), token.encode()):
        return 'service:nextai'
    issuer = os.environ.get('NEXTSHIELD_ISSUER', '')
    url = os.environ.get('NEXTSHIELD_JWKS_URL', '')
    institution = os.environ.get('NEXTSHIELD_INSTITUTION_ID', '')
    if not token:
        raise HTTPException(401, 'unauthorized')
    if not issuer or not url or not institution:
        raise HTTPException(401, 'unauthorized')
    try:
        key = jwks(url).get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=['RS256'], issuer=issuer,
            audience='nextshield-api', options={'require': ['exp','iat','sub','iss','aud']})
    except (jwt.PyJWTError, ValueError, OSError):
        raise HTTPException(401, 'unauthorized') from None
    if claims.get('institution_id') != institution or 'nextshield.view' not in claims.get('realm_access', {}).get('roles', []):
        raise HTTPException(403, 'scope_denied')
    return 'user:' + institution + ':' + claims['sub']
