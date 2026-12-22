#!/bin/sh
set -eu
umask 077
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/nextshield-demo.XXXXXX")
trap 'rm -rf "$build"' EXIT
src="$here/../src/org/humancentered/nextshield/PrivacyShield.java"
javac --release 17 -d "$build" "$src" "$here/ShieldDemo.java"
java -cp "$build" ShieldDemo
