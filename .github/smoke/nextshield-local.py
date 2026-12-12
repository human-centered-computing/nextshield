"""Synthetic-only, loopback-only NextShield release-candidate smoke."""
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

ISSUER = "http://127.0.0.1:18199/realms/fixture"
BASE = "http://127.0.0.1:8188"
INSTITUTION = "synthetic-institution"
CLIENT = build_opener(ProxyHandler({}))


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(key, sub="synthetic-alice", institution=INSTITUTION, aud="nextshield-api", roles=("nextshield.view",)):
    head = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "fixture"}).encode())
    now = int(time.time())
    claims = b64(json.dumps({"sub": sub, "iss": ISSUER, "aud": aud, "iat": now, "exp": now + 120,
                             "institution_id": institution, "realm_access": {"roles": list(roles)}}).encode())
    data = f"{head}.{claims}".encode()
    signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key],
                              input=data, capture_output=True, check=True).stdout
    return data.decode() + "." + b64(signature)


def serve(key):
    n = subprocess.run(["openssl", "rsa", "-in", key, "-noout", "-modulus"],
                       capture_output=True, check=True, text=True).stdout.strip().split("=", 1)[1]
    jwks = json.dumps({"keys": [{"kty": "RSA", "alg": "RS256", "kid": "fixture",
                                "n": b64(bytes.fromhex(n)), "e": "AQAB"}]}).encode()
    class Server(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/jwks":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(jwks)))
            self.end_headers()
            self.wfile.write(jwks)
        def log_message(self, *_):
            pass
    ThreadingHTTPServer(("127.0.0.1", 18199), Server).serve_forever()


def request(path, status, token=None, payload=None, method=None, restore_key=None):
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if restore_key:
        headers["X-NextShield-Session-Key"] = restore_key
    data = json.dumps(payload).encode() if payload is not None else None
    try:
        reply = CLIENT.open(Request(BASE + path, data=data, headers=headers, method=method), timeout=5)
    except HTTPError as error:
        reply = error
    with reply:
        if reply.status != status:
            raise AssertionError(f"{path.split('/sessions/',1)[0]} returned {reply.status}; expected {status}")
        if status == 200:
            assert "no-store" in reply.headers.get("Cache-Control", ""), "Privacy headers missing"
            return json.load(reply)


def test(key):
    for _ in range(30):
        try:
            request("/healthz", 200)
            break
        except OSError:
            time.sleep(2)
    else:
        raise AssertionError("NextShield did not reach healthy container runtime")
    sample = "Fixture Zebra: contact synthetic@example.invalid"
    sent = {"text":sample, "manual_terms":["Fixture Zebra"]}
    request("/api/v1/encode", 401, payload=sent)
    request("/api/v1/encode", 401, jwt(key, aud="wrong"), sent)
    request("/api/v1/encode", 403, jwt(key, institution="other"), sent)
    request("/api/v1/encode", 403, jwt(key, roles=()), sent)
    owner, other = jwt(key), jwt(key, sub="synthetic-bob")
    service = os.environ["NEXTSHIELD_SERVICE_TOKEN"]
    encoded = request("/api/v1/encode", 200, owner, sent)
    masked = encoded["masked_text"]
    assert "synthetic@example.invalid" not in masked and "Fixture Zebra" not in masked
    assert encoded["review_required"] is True
    capability = {"session_id":encoded["session_id"],"restore_key":encoded["restore_key"]}
    restore = {"text":masked, **capability}
    session = "/api/v1/sessions/" + encoded["session_id"]
    request("/api/v1/decode", 404, other, restore)
    request("/api/v1/decode", 404, service, restore)
    request("/api/v1/encode", 404, other, {**sent,**capability})
    request(session, 404, other, method="DELETE", restore_key=encoded["restore_key"])
    request(session+"/dictionary", 403, service, restore_key=encoded["restore_key"])
    assert request("/api/v1/decode", 200, owner, restore)["text"] == sample
    assert request(session+"/dictionary", 200, owner, restore_key=encoded["restore_key"])
    owner_delete = request(session, 200, owner, method="DELETE", restore_key=encoded["restore_key"])
    assert owner_delete
    request("/api/v1/decode", 404, owner, restore)
    service_encoded = request("/api/v1/encode", 200, service, sent)
    assert "dictionary" not in service_encoded
    service_restore = {f:service_encoded[f] for f in ("session_id", "restore_key")}
    service_restore["text"] = service_encoded["masked_text"]
    request("/api/v1/decode", 404, owner, service_restore)
    assert request("/api/v1/decode", 200, service, service_restore)["text"] == sample
    print("PASS: container health, signed institution and scope, owner masking/rehydration and deletion, cross-owner and cross-service isolation")


if __name__ == "__main__":
    {"serve": serve, "test": test}[sys.argv[1]](sys.argv[2])
