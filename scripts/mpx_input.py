#!/usr/bin/env python3
"""Compare an offline MPX proposal with a separately supplied library pin."""
import json
import os
import re
import sys


MAX_BYTES = 4096
LOCAL_IMAGE = re.compile(r"localhost/mpx@sha256:(?P<digest>[0-9a-f]{64})")
PROFILE = {
    "schema": "mpx-static-release-input/v1",
    "sourceVisibility": "private",
    "delivery": "local-oci",
    "imagePullPolicy": "Never",
    "ingress": "deny-all",
    "egress": "deny-all",
    "service": False,
    "routing": False,
    "additionalRBAC": False,
    "automountServiceAccountToken": False,
    "deploymentReady": False,
}


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def document(payload: bytes) -> dict:
    if len(payload) > MAX_BYTES:
        raise ValueError("oversized input")
    value = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def release(pin: dict) -> dict:
    """Project deploy/library.json without accepting a tag or registry choice."""
    if (set(pin) != {"source", "image", "archive", "manifest"}
            or not all(isinstance(field, str) for field in pin.values())
            or not re.fullmatch(r"[0-9a-f]{40}", pin["source"])
            or pin["source"] == "0" * 40
            or not re.fullmatch(r"[0-9a-f]{64}", pin["archive"])
            or not re.fullmatch(r"[0-9a-f]{64}", pin["manifest"])):
        raise ValueError("invalid MPX library pin")
    image = LOCAL_IMAGE.fullmatch(pin["image"])
    if not image:
        raise ValueError("invalid MPX local image")
    hashes = {image["digest"], pin["archive"], pin["manifest"]}
    if "0" * 64 in hashes or len(hashes) != 3:
        raise ValueError("missing or reused MPX digest")
    return {
        "application": "mpx",
        "platform": "linux/arm64",
        "sourceSha": pin["source"],
        "ociImageDigest": "sha256:" + image["digest"],
        "archiveSha256": pin["archive"],
        "helmManifestSha256": pin["manifest"],
    }


def check(proposal: bytes, library: bytes) -> None:
    """Validate declarations only. The library's manifest hashes the Helm file."""
    expected = release(document(library))
    candidate = document(proposal)
    if candidate.pop("release", None) != expected:
        raise ValueError("MPX release pin mismatch")
    # Python compares False equal to 0 and 0.0. Require the JSON types too.
    if candidate != PROFILE or any(type(candidate[k]) is not type(v) for k, v in PROFILE.items()):
        raise ValueError("invalid MPX profile")


def main() -> int:
    try:
        pin = os.environ.get("MPX_LIBRARY_PIN")
        if len(sys.argv) != 1 or not pin or sys.stdin is None:
            raise ValueError("expected a pin and standard input only")
        check(sys.stdin.buffer.read(MAX_BYTES + 1), pin.encode("utf-8"))
    except (OSError, ValueError, RecursionError):
        print("MPX_STATIC_INPUT=DENY")
        return 1
    print("MPX_STATIC_INPUT=MATCH")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
