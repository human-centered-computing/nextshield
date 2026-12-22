#!/usr/bin/env python3
"""Validate a trusted, packaged NextShield policy; never read live diagnostic data."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
from types import MappingProxyType

SOURCE = Path(__file__).with_name("diagnostics-v1.json")
EVENT_FIELDS = {"module", "code", "severity", "component", "message", "dependency", "httpStatus"}
MODULE = re.compile(r"next[a-z0-9]{1,24}", re.ASCII)
CODE = re.compile(r"[A-Z][A-Z0-9_]{2,47}", re.ASCII)
COMPONENT = re.compile(r"[a-z0-9]+(?:[.-][a-z0-9]+){1,7}", re.ASCII)
MESSAGE = re.compile(r"[A-Za-z0-9 ,.'()-]{8,144}", re.ASCII)
VERSION = re.compile(
    r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(?:-SNAPSHOT|-(?:rc|beta|alpha)\.[0-9]{1,5})?",
    re.ASCII,
)


class PolicyError(ValueError):
    """A generic rejection, never carrying rejected values."""


@dataclass(frozen=True)
class Event:
    module: str
    code: str
    severity: str
    component: str
    message: str
    dependency: str
    httpStatus: int


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError("Invalid diagnostic policy")
        result[key] = value
    return result


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def load_policy(raw: bytes):
    """Load only a reviewed release artifact, not a record supplied by a caller."""
    if len(raw) > 65_536:
        raise PolicyError("Invalid diagnostic policy")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if (not isinstance(data, dict) or set(data) != {"schemaVersion", "events"}
                or type(data["schemaVersion"]) is not int or data["schemaVersion"] != 1
                or not isinstance(data["events"], list) or not 1 <= len(data["events"]) <= 200):
            raise PolicyError("Invalid diagnostic policy")
        events = {}
        for row in data["events"]:
            if (not isinstance(row, dict) or set(row) != EVENT_FIELDS
                    or not _matches(MODULE, row["module"])
                    or not _matches(MODULE, row["dependency"])
                    or not _matches(CODE, row["code"])
                    or not isinstance(row["severity"], str) or row["severity"] not in {"WARN", "ERROR"}
                    or not _matches(COMPONENT, row["component"])
                    or len(row["component"]) > 80
                    or not row["component"].startswith(row["module"] + ".")
                    or not _matches(MESSAGE, row["message"])
                    or type(row["httpStatus"]) is not int or not 400 <= row["httpStatus"] <= 599):
                raise PolicyError("Invalid diagnostic policy")
            key = row["module"], row["code"]
            if key in events:
                raise PolicyError("Invalid diagnostic policy")
            events[key] = Event(**row)
        return MappingProxyType(events)
    except (ValueError, TypeError, RecursionError):
        raise PolicyError("Invalid diagnostic policy") from None


def project(events, source_module: str, event_code: str, build_version=None):
    """Project a code using an already authenticated module ID and trusted build version."""
    if not _matches(MODULE, source_module) or not _matches(CODE, event_code):
        raise PolicyError("Diagnostic event not allowed")
    event = events.get((source_module, event_code))
    if event is None:
        raise PolicyError("Diagnostic event not allowed")
    result = asdict(event)
    if isinstance(build_version, str) and len(build_version) <= 32 and VERSION.fullmatch(build_version):
        result["moduleVersion"] = build_version
    return result


def main():
    # Fixed path and no runtime inputs: this is a build/release policy check.
    if len(sys.argv) != 1:
        print("This checker accepts no runtime data.", file=sys.stderr)
        return 2
    try:
        raw = SOURCE.read_bytes()
        events = load_policy(raw)
    except (PolicyError, OSError):
        print("Invalid diagnostic policy", file=sys.stderr)
        return 1
    print(f"NextShield diagnostics-v1: {len(events)} registered events; SHA-256 {sha256(raw).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
