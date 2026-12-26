"""Synthetic projections only. Nothing here is a release or a selection."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/mpx_input.py"
spec = importlib.util.spec_from_file_location("mpx_input", SCRIPT)
mpx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mpx)


def encode(value):
    return json.dumps(value).encode()


class MPXInputTests(unittest.TestCase):
    def setUp(self):
        # State every field independently of the implementation.
        self.pin = {
            "source": "a" * 40, "image": "localhost/mpx@sha256:" + "b" * 64,
            "archive": "c" * 64, "manifest": "d" * 64,
        }
        self.release = {
            "application": "mpx", "platform": "linux/arm64", "sourceSha": "a" * 40,
            "ociImageDigest": "sha256:" + "b" * 64, "archiveSha256": "c" * 64,
            "helmManifestSha256": "d" * 64,
        }
        self.proposal = {
            "schema": "mpx-static-release-input/v1", "release": self.release,
            "sourceVisibility": "private", "delivery": "local-oci", "imagePullPolicy": "Never",
            "ingress": "deny-all", "egress": "deny-all", "service": False,
            "routing": False, "additionalRBAC": False, "automountServiceAccountToken": False,
            "deploymentReady": False,
        }
        self.expected = encode(self.pin)
        self.payload = encode(self.proposal)
        mpx.check(self.payload, self.expected)

    def test_malformed_library_pin_is_refused_before_comparison(self):
        bad_hashes = ("0" * 64, "A" * 64, "g" * 64, "a" * 63, "a" * 65, "a" * 64 + "\n")
        mutations = {
            "source": ("0" * 40, "a" * 39, "A" * 40, "g" * 40),
            "image": tuple("localhost/mpx@sha256:" + bad for bad in bad_hashes),
            "archive": (*bad_hashes, self.release["ociImageDigest"], self.pin["manifest"]),
            "manifest": (*bad_hashes, self.release["ociImageDigest"], "b" * 64),
        }
        for key, values in mutations.items():
            for value in (*values, None, False, 1, [], {}):
                pin = {**self.pin, key: value}
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    mpx.release(pin)

    def test_no_other_image_even_with_the_same_digest(self):
        digest = self.release["ociImageDigest"]
        for image in ("localhost/mpx:latest", "localhost/mpx:latest@" + digest,
                      "localhost/other@" + digest, "example.invalid/mpx@" + digest, digest):
            with self.subTest(image=image), self.assertRaisesRegex(ValueError, "local image"):
                mpx.check(self.payload, encode(dict(self.pin, image=image)))

    def test_each_independent_pin_must_match_the_right_bytes(self):
        for key, value in (("source", "e" * 40), ("image", "localhost/mpx@sha256:" + "e" * 64),
                           ("archive", "e" * 64), ("manifest", "e" * 64)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "mismatch"):
                mpx.check(self.payload, encode({**self.pin, key: value}))
        for key, value in (("application", "other"), ("platform", "linux/amd64"),
                           ("platform", "darwin/arm64"), ("ociImageDigest", "sha256:" + self.pin["manifest"]),
                           ("helmManifestSha256", "b" * 64), ("archiveSha256", self.pin["manifest"])):
            changed = {**self.release, key: value}
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "mismatch"):
                mpx.check(encode(dict(self.proposal, release=changed)), self.expected)

    def test_no_missing_keys_or_extra_authority_at_any_level(self):
        extras = ("selector", "replicas", "registry", "tag", "chartRef", "publisher",
                  "repository", "secretRef", "imagePullSecrets", "namespace", "storage",
                  "hostNetwork", "ports", "serviceAccountName", "values", "receipt", "manifestDigest")
        for original in (self.proposal, self.release, self.pin):
            for key in (*original, *extras):
                changed = original.copy()
                if key in original:
                    del changed[key]
                else:
                    changed[key] = "unexpected"
                with self.subTest(fields=list(original), key=key), self.assertRaises(ValueError):
                    if original is self.pin:
                        mpx.check(self.payload, encode(changed))
                    elif original is self.release:
                        mpx.check(encode(dict(self.proposal, release=changed)), self.expected)
                    else:
                        mpx.check(encode(changed), self.expected)

    def test_no_policy_relaxation_or_boolean_coercion(self):
        changes = {
            "schema": "mpx-static-release-input/v2", "sourceVisibility": "public",
            "delivery": "registry", "imagePullPolicy": "IfNotPresent",
            "ingress": "allow", "egress": "allow",
        }
        for key, original in self.proposal.items():
            if key == "release":
                continue
            values = (True, 0, 0.0, "false", None) if original is False else (changes[key],)
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "profile"):
                    mpx.check(encode({**self.proposal, key: value}), self.expected)

    def test_non_unique_malformed_or_oversized_documents_are_denied(self):
        duplicate = self.expected.replace(b'{', b'{"image":"other",', 1)
        nested = self.payload.replace(b'"platform":', b'"platf\\u006frm":"linux/amd64","platform":')
        repeated = self.payload.replace(b'{', b'{"service":true,', 1)
        for proposal, pin in ((nested, self.expected), (repeated, self.expected), (self.payload, duplicate)):
            with self.assertRaisesRegex(ValueError, "duplicate"):
                mpx.check(proposal, pin)
        for bad in (b"", b"[]", b"null", b"\xff", b"NaN", b"{}{}"):
            with self.assertRaises(ValueError):
                mpx.check(bad, self.expected)
            with self.assertRaises(ValueError):
                mpx.check(self.payload, bad)
        payload = self.payload.ljust(4096)
        expected = self.expected.ljust(4096)
        mpx.check(payload, expected)
        with self.assertRaisesRegex(ValueError, "oversized"):
            mpx.check(payload + b" ", expected)
        with self.assertRaisesRegex(ValueError, "oversized"):
            mpx.check(payload, expected + b" ")

    def test_cli_requires_separate_pin_and_never_repeats_inputs(self):
        env = {"MPX_LIBRARY_PIN": self.expected.decode()}
        cases = (
            (self.payload, env, [], 0),
            (self.payload, {}, [], 1),
            (self.payload, {"MPX_LIBRARY_PIN": "rejected-pin"}, [], 1),
            (self.payload, env, ["rejected-argument"], 1),
            (b'{"rejected-field":true}', env, [], 1),
            (self.payload.ljust(4097), env, [], 1),
            (b"[" * 1500 + b"]" * 1500, env, [], 1),
        )
        for index, (payload, environment, args, code) in enumerate(cases):
            with self.subTest(case=index):
                result = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), *args],
                                        env=environment, input=payload, capture_output=True, timeout=5)
                message = b"MPX_STATIC_INPUT=DENY\n" if code else b"MPX_STATIC_INPUT=MATCH\n"
                self.assertEqual((result.returncode, result.stdout, result.stderr), (code, message, b""))
