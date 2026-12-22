#!/bin/sh
set -eu
umask 077
source=$(CDPATH='' cd "$(dirname "$0")" && pwd -P)
root=$(git -C "$source" rev-parse --show-toplevel)
work=$(CDPATH='' cd "${NEXTSHIELD_FIXTURE_WORKSPACE:?set a private runtime directory outside the checkout}" && pwd -P)
case "$work/" in "$root/"*) printf '%s
' 'Runtime directory must be outside the source checkout.' >&2; exit 2;; esac
mode=${1:-test}
case "$mode" in test|serve) ;; *) exit 2;; esac
unset DOCKER_HOST DOCKER_CONTEXT
context=$(docker context show)
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$context")" in unix://*) ;; *) exit 2;; esac
ref=${NEXTSHIELD_FIXTURE_JAVA_REVISION:?set the pinned canonical Java revision}
case "$ref" in *[!a-f0-9]*) exit 2;; esac
test "${#ref}" = 40
git -C "$root" cat-file -e "$ref^{commit}"
img=${NEXTSHIELD_FIXTURE_JAVA_IMAGE:?set a prebuilt pinned canonical NextShield image}
nodeImage=${NEXTSHIELD_FIXTURE_NODE_IMAGE:?set a prebuilt local Node image}
if [ "$mode" = serve ]; then
  issuer=${NEXTSHIELD_FIXTURE_ISSUER:?set the localhost NextID issuer}
  portalClient=${NEXTSHIELD_FIXTURE_PORTAL_CLIENT:?set the localhost portal client}
else
  issuer=http://nextlife.localhost/id/realms/fixture
  portalClient=fixture-portal
fi
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$img")" = "$ref"
docker image inspect "$nodeImage" >/dev/null
scratch=$(mktemp -d "$work/.runtime.XXXXXX")
side= java= net=
cleanup(){
  [ -z "$java" ] || docker rm -f "$java" >/dev/null 2>&1 || true
  [ -z "$side" ] || docker rm -f "$side" >/dev/null 2>&1 || true
  [ -z "$net" ] || docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 1' INT HUP TERM
secrets="$scratch/private"; mkdir "$secrets" "$scratch/adapter"
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=nextshield-synthetic.internal -addext 'subjectAltName=DNS:nextshield-synthetic.internal,IP:127.0.0.1' -keyout "$scratch/server.key" -out "$secrets/server.crt" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj /CN=nextshield-local-synthetic-fixture -keyout "$secrets/client.key" -out "$secrets/client.crt" >/dev/null 2>&1
openssl rand -hex 22 | tr -d '\n' > "$secrets/pass"
keytool -importcert -alias fixture -storetype PKCS12 -keystore "$secrets/trust.p12" -storepass:file "$secrets/pass" -file "$secrets/client.crt" -noprompt >/dev/null 2>&1
openssl pkcs12 -export -inkey "$scratch/server.key" -in "$secrets/server.crt" -out "$secrets/server.p12" -passout "file:$secrets/pass"
openssl rand -out "$secrets/receipt.bin" 32
pin=$(openssl x509 -in "$secrets/client.crt" -outform DER | openssl dgst -sha256 | awk '{print $NF}')
cp "$source/adapter.mjs" "$source/fixture-test.mjs" "$source/fixture-replay.mjs" "$scratch/adapter/"
chmod 755 "$secrets" "$scratch/adapter"
chmod 644 "$secrets/"* "$scratch/adapter/"*
nonce=$(openssl rand -hex 5)
kind=none
if [ "$mode" = serve ]; then
  net="nextshield-synthetic-$nonce"
  subnet=$(python3 - <<'PY'
import subprocess,json,ipaddress,secrets
ids=subprocess.check_output(["docker","network","ls","-q"],text=True).split()
data=json.loads(subprocess.check_output(["docker","network","inspect",*ids],text=True))
used=[ipaddress.ip_network(c["Subnet"],strict=False) for n in data for c in (n.get("IPAM",{}).get("Config") or []) if c.get("Subnet") and ":" not in c["Subnet"]]
for i in range(100):
 n=ipaddress.ip_network(f"10.250.{secrets.randbelow(256)}.{16*secrets.randbelow(16)}/28")
 if not any(n.overlaps(x) for x in used): print(n); break
else: raise SystemExit("no private Docker fixture subnet")
PY
)
  docker network create --internal --subnet "$subnet" "$net" >/dev/null
  kind=$net
fi
side=$(docker run -d --name "nextshield-synthetic-adapter-$nonce" --pull never --network "$kind" \
 --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --log-driver none \
 -e NEXTSHIELD_FIXTURE_ISSUER="$issuer" -e NEXTSHIELD_FIXTURE_PORTAL_CLIENT="$portalClient" \
 --mount "type=bind,src=$scratch/adapter,dst=/service,readonly" \
 --mount "type=bind,src=$secrets,dst=/fixture,readonly" --entrypoint node "$nodeImage" /service/adapter.mjs)
java=$(docker run -d --name "nextshield-synthetic-java-$nonce" --pull never --network "container:$side" \
 --read-only --tmpfs /tmp:rw,nosuid,noexec,nodev,size=8m --cap-drop ALL --security-opt no-new-privileges --log-driver none \
 --mount "type=bind,src=$secrets,dst=/fixture,readonly" \
 -e NEXTSHIELD_KEYSTORE_FILE=/fixture/server.p12 -e NEXTSHIELD_KEYSTORE_PASSWORD_FILE=/fixture/pass \
 -e NEXTSHIELD_TRUSTSTORE_FILE=/fixture/trust.p12 -e NEXTSHIELD_TRUSTSTORE_PASSWORD_FILE=/fixture/pass \
 -e NEXTSHIELD_RECEIPT_KEY_FILE=/fixture/receipt.bin -e NEXTSHIELD_CLIENT_SHA256="$pin" \
 -e NEXTSHIELD_TENANT=fixture -e NEXTSHIELD_SUBJECT=fixture-service \
 -e NEXTSHIELD_BIND=127.0.0.1 -e NEXTSHIELD_PORT=8443 "$img")
test "$(docker inspect --format '{{len .HostConfig.PortBindings}}' "$side")/$(docker inspect --format '{{len .HostConfig.PortBindings}}' "$java")" = 0/0
docker exec "$side" node /service/fixture-test.mjs
if [ "$mode" = test ] && [ "${NEXTSHIELD_FIXTURE_VERIFY_PAIR_RESTART:-0}" = 1 ]; then
  printf '%s\n' 'Starting optional isolated pair restart check'
  replay=$(docker exec "$side" node /service/fixture-replay.mjs capture)
  docker restart --time 3 "$side" >/dev/null
  # The Java sibling must explicitly rejoin the adapter's replacement namespace.
  docker restart --time 3 "$java" >/dev/null
  docker exec "$side" node /service/fixture-test.mjs
  printf '%s' "$replay" | docker exec -i "$side" node /service/fixture-replay.mjs verify
  unset replay
  printf '%s\n' 'PASS isolated pair restart kept private fixture mounts and restored the mTLS connection'
fi
if [ "$mode" = serve ]; then
  printf 'Adapter network=%s name=nextshield-synthetic-adapter-%s (no host ports, only bounded fixture API)\n' "$net" "$nonce"
  trap - EXIT INT HUP TERM
fi
