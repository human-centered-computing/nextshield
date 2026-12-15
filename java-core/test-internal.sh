#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/nextshield-mtls.XXXXXX")
pid=
cleanup() {
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tmp/server.key" -out "$tmp/server.crt" >/dev/null 2>&1
for name in client other; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$name" -keyout "$tmp/$name.key" -out "$tmp/$name.crt" >/dev/null 2>&1
  keytool -importcert -alias "$name" -storetype PKCS12 -keystore "$tmp/trust.p12" -storepass synthetic-fixture -file "$tmp/$name.crt" -noprompt >/dev/null 2>&1
done
openssl pkcs12 -export -inkey "$tmp/server.key" -in "$tmp/server.crt" -out "$tmp/server.p12" -passout pass:synthetic-fixture
openssl rand -out "$tmp/receipt.bin" 32
printf '%s' synthetic-fixture > "$tmp/pass"
pin=$(openssl x509 -in "$tmp/client.crt" -outform DER | openssl dgst -sha256 | awk '{print $NF}')
javac --release 17 -d "$tmp/classes" src/org/humancentered/nextshield/*.java
cat > "$tmp/FreePort.java" <<'JAVA'
import java.net.*;
class FreePort {
  public static void main(String[] args) throws Exception {
    try (var listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      System.out.println(listener.getLocalPort());
    }
  }
}
JAVA
port=$(java "$tmp/FreePort.java")
env NEXTSHIELD_KEYSTORE_FILE="$tmp/server.p12" NEXTSHIELD_KEYSTORE_PASSWORD_FILE="$tmp/pass" \
 NEXTSHIELD_TRUSTSTORE_FILE="$tmp/trust.p12" NEXTSHIELD_TRUSTSTORE_PASSWORD_FILE="$tmp/pass" \
 NEXTSHIELD_RECEIPT_KEY_FILE="$tmp/receipt.bin" NEXTSHIELD_CLIENT_SHA256="$pin" \
 NEXTSHIELD_TENANT=fixture NEXTSHIELD_SUBJECT=fixture-service NEXTSHIELD_BIND=127.0.0.1 NEXTSHIELD_PORT="$port" \
 java --add-modules jdk.httpserver -cp "$tmp/classes" org.humancentered.nextshield.InternalApi > "$tmp/log" 2>&1 &
pid=$!
url="https://127.0.0.1:$port/v1"
send() { curl -fsS --max-time 4 --cacert "$tmp/server.crt" --cert "$tmp/client.crt" --key "$tmp/client.key" "$@"; }
for i in 1 2 3 4 5 6 7 8; do
  if [ "$(send "$url/health" 2>/dev/null)" = OK ]; then break; fi
  sleep 1
done
[ "$(send "$url/health")" = OK ]
if curl -fsS --max-time 4 --cacert "$tmp/server.crt" "$url/health" >/dev/null 2>&1; then exit 1; fi
[ "$(curl -sS --max-time 4 --cacert "$tmp/server.crt" --cert "$tmp/other.crt" --key "$tmp/other.key" -w '%{http_code}' -o /dev/null "$url/health")" = 403 ]
original=$(printf 'E-posta: fixture@example.invalid\nKurum üyeliği: Fixture Team')
normal=$(send --data-urlencode "text=$original" "$url/mask")
case "$normal" in *fixture@example.invalid*) exit 1;; *"Fixture Team"*) ;; *) exit 1;; esac
masked=$(send -D "$tmp/headers" --data-urlencode "text=$original" -d mode=strict "$url/mask")
case "$masked" in *fixture@example.invalid*|*"Fixture Team"*) exit 1;; esac
receipt=$(awk 'tolower($1)=="x-nextshield-receipt:" {gsub(/\r/,"",$2);print $2}' "$tmp/headers")
[ -n "$receipt" ]
processed=$(printf 'Report\n%s' "$masked")
restore() {
  send --data-urlencode "original=$original" --data-urlencode "masked=$masked" \
    --data-urlencode "processed=$1" --data-urlencode "receipt=$receipt" -d mode=strict "$url/restore"
}
[ "$(restore "$processed")" = "$(printf 'Report\n%s' "$original")" ]
if restore 'Missing masks' >/dev/null 2>&1; then exit 1; fi
if send -d 'text=%ff&mode=strict' "$url/mask" >/dev/null 2>&1; then exit 1; fi
if send -d 'text=a&mode=strict&mode=normal' "$url/mask" >/dev/null 2>&1; then exit 1; fi
[ ! -s "$tmp/log" ]
printf '%s\n' 'Java internal mTLS service synthetic controls passed: 10'
