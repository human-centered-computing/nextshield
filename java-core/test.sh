#!/bin/sh
set -eu

cd "$(dirname "$0")"
classes=$(mktemp -d "${TMPDIR:-/tmp}/nextshield-java.XXXXXX")
trap 'rm -rf "$classes"' EXIT HUP INT TERM

javac --release 17 -d "$classes" \
  src/org/humancentered/nextshield/PrivacyShield.java \
  src/org/humancentered/nextshield/TypedSanitizer.java \
  test/org/humancentered/nextshield/StatelessTest.java \
  test/org/humancentered/nextshield/TypedSanitizerTest.java
java -cp "$classes" org.humancentered.nextshield.StatelessTest
java -cp "$classes" org.humancentered.nextshield.TypedSanitizerTest
