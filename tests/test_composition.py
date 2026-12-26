"""Prove that the extracted composition admits selections, not new authority."""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("composition", ROOT / "scripts/validate.py")
composition = importlib.util.module_from_spec(spec)
spec.loader.exec_module(composition)


class CompositionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for relative in ("kubernetes", "policies", "docs/assurance", "mpx"):
            shutil.copytree(ROOT / relative, self.root / relative)

    def receipt(self):
        return json.loads((self.root / composition.RECEIPT).read_text())

    def write_receipt(self, value):
        (self.root / composition.RECEIPT).write_text(composition.artifacts.render_receipt_json(value))

    def test_the_boundary_is_exactly_the_declared_active_applications(self):
        """Derived from the declaration, so promoting a slug cannot skip it.

        The predecessor named the two applications inline, which made a
        promotion look like a test edit. The set under test is the map, and the
        map is what the receipt closure is required to bind exactly.
        """

        selections, _ = composition.check(self.root)
        self.assertEqual(set(selections), set(composition.APPLICATIONS))
        self.assertIn("obsync", selections)
        for slug, value in selections.items():
            self.assertEqual(value.chart_repository, f"ghcr.io/snaraj/charts/{slug}")
            self.assertTrue(value.subject.endswith("/release-publisher.yml@refs/heads/main"))

    def test_missing_default_deny_and_extra_resources_are_rejected(self):
        path = self.root / "kubernetes/websites/naranjo-online/default-deny.yaml"
        original = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "inventory"):
            composition.check(self.root)
        path.write_bytes(original)
        extra = path.with_name("extra.yaml")
        extra.write_text("apiVersion: v1\nkind: ConfigMap\n")
        with self.assertRaisesRegex(ValueError, "inventory"):
            composition.check(self.root)

    def test_changes_to_installed_boundaries_are_rejected(self):
        changes = (
            ("source.yaml", "provider: cosign", "provider: other"),
            ("source.yaml", "@refs/heads/main$", "@refs/heads/other$"),
            ("source.yaml", "  interval: 1m0s", "  interval: 10m0s"),
            ("source.yaml", "  timeout: 60s", "  timeout: 60s\n  secretRef:\n    name: registry"),
            ("release.yaml", "  maxHistory: 2", "  maxHistory: 5"),
            ("release.yaml", "    deploymentReady: true", "    deploymentReady: true\n    image: replacement"),
            ("release.yaml", "  serviceAccountName: helm-reconciler", "  serviceAccountName: default"),
            ("release.yaml", "    name: naranjo-online-chart", "    name: naranjo-online-chart\n    namespace: another"),
            ("default-deny.yaml", "    - Egress", "    - Ingress"),
            ("kustomization.yaml", "  - default-deny.yaml", "  - release.yaml"),
        )
        for name, before, after in changes:
            with self.subTest(file=name, mutation=after):
                path = self.root / "kubernetes/websites/naranjo-online" / name
                original = path.read_text()
                self.assertEqual(original.count(before), 1)
                try:
                    path.write_text(original.replace(before, after))
                    with self.assertRaisesRegex(
                        ValueError,
                        "reviewed application boundary"
                        "|is not a spec key of the reviewed"
                        "|is not a spec.chartRef field of the reviewed"
                        "|is not the reviewed matcher"
                        "|spec.verify.provider is not the reviewed"
                        "|does not compose exactly the other files",
                    ):
                        composition.check(self.root)
                finally:
                    path.write_text(original)

    def test_symbolic_manifest_files_are_rejected(self):
        path = self.root / "kubernetes/websites/naranjo-online/default-deny.yaml"
        replacement = self.root / "replacement.yaml"
        replacement.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(replacement)
        with self.assertRaisesRegex(ValueError, "ordinary file"):
            composition.check(self.root)

    def test_duplicate_json_keys_do_not_silently_replace_policy(self):
        path = self.root / "policies/manifest-shapes.json"
        path.write_text('{"same": "first", "same": "last"}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            composition.check(self.root)

    def test_receipt_identity_and_canonical_bytes_are_required(self):
        original = self.receipt()
        foreign = json.loads(json.dumps(original))
        foreign["records"]["naranjo-online"]["signer"]["subject"] = "foreign-publisher"
        self.write_receipt(foreign)
        with self.assertRaisesRegex(ValueError, "identity disagree"):
            composition.check(self.root)
        self.write_receipt(original)
        path = self.root / composition.RECEIPT
        path.write_text(path.read_text() + "\n")
        with self.assertRaisesRegex(ValueError, "not canonical"):
            composition.check(self.root)

    def test_receipt_tool_inventory_and_versions_are_closed(self):
        original = self.receipt()
        changes = (
            lambda tools: tools.pop("oras"),
            lambda tools: tools.update(extra="1.2.3"),
            lambda tools: tools.update(oras="v1.3.4"),
            lambda tools: tools.update(oras="1.03.4"),
            lambda tools: tools.update(oras=True),
            lambda tools: tools.update(cosign=None),
        )
        for mutate in changes:
            receipt = json.loads(json.dumps(original))
            mutate(receipt["tools"])
            self.write_receipt(receipt)
            with self.assertRaisesRegex(ValueError, "authority is not exact"):
                composition.check(self.root)

    def test_a_new_selection_changes_only_the_two_permitted_fields(self):
        receipt = self.receipt()
        old = receipt["records"]["naranjo-online"]
        path = self.root / "kubernetes/websites/naranjo-online/source.yaml"
        major, minor, patch_number = old["chartTag"].split(".")
        successor = f"{major}.{minor}.{int(patch_number) + 1}"
        digest = "sha256:" + "1" * 64
        path.write_text(path.read_text().replace(f'"{old["chartTag"]}"', f'"{successor}"').replace(old["manifestDigest"], digest))
        old["chartTag"], old["manifestDigest"] = successor, digest
        old["chart"]["version"] = old["chart"]["appVersion"] = successor
        old["workloadImage"] = f"ghcr.io/snaraj/naranjo-online:v{successor}@{digest}"
        self.write_receipt(receipt)
        selections, _ = composition.check(self.root)
        self.assertEqual(selections["naranjo-online"].version, successor)
        # A structural selection is not artifact proof: mismatching fresh
        # evidence must still fail the distinct acquisition gate.
        with patch.object(composition.artifacts, "acquire", return_value=({}, {})):
            with self.assertRaisesRegex(ValueError, "fresh acquisition"):
                composition.verify(self.root)

    # A third application cannot simply be appended to APPLICATIONS before its
    # publisher cuts a release: there is no acquired artifact and no receipt
    # record to point at. PENDING_APPLICATIONS is the narrower declaration that
    # admits its directory without admitting it to the receipt closure, and
    # every rule below is an INVERSION of an active application's rule rather
    # than an exemption from it. Each is proven in both directions, because a
    # pending rule that only ever fires on pending input would let the active
    # rule rot unnoticed and vice versa.

    def pending_application(self, slug="pending-fixture", template="obsync"):
        """Declare a synthetic PENDING application, and prove it admissible.

        Activation emptied `PENDING_APPLICATIONS`, and the predecessor answered
        that with a SKIP in every test below. Review proved the answer wrong:
        those callers were not all pending-only contracts. The signer
        matcher-list closure, document and spec closure, the fetch-path closure,
        the storage refusal and the undeclared-directory refusal are GENERAL
        rules with three ACTIVE subjects, and skipping them lost a real
        regression detector — the suite stayed green with the matcher-list guard
        deleted. Those tests now run against the active applications, and this
        fixture carries the four rules that are genuinely pending-only, so they
        are exercised against a declared pending application rather than parked
        until one exists again.

        The fixture is an active application's directory copied under a new
        slug, inventoried and byte-pinned like any other, with the two pending
        INVERSIONS applied: the sentinel digest, and a release that is suspended
        and not ready. `check` runs before this returns, so the fixture is
        proven admissible and every refusal below is caused by the mutation
        under test rather than by the fixture.
        """

        composition.PENDING_APPLICATIONS[slug] = slug
        composition.NAMESPACES[slug] = composition.NAMESPACES[template]
        self.addCleanup(composition.PENDING_APPLICATIONS.pop, slug, None)
        self.addCleanup(composition.NAMESPACES.pop, slug, None)
        source = self.root / "kubernetes/websites" / template
        target = self.root / "kubernetes/websites" / slug
        target.mkdir()
        shapes_path = self.root / "policies/manifest-shapes.json"
        shapes = json.loads(shapes_path.read_text())
        for name in composition.FILES:
            text = (source / name).read_text().replace(template, slug)
            if name == "source.yaml":
                text = composition.DIGEST_LINE.sub(
                    "    digest: " + composition.SENTINEL_DIGEST, text)
            if name == "release.yaml":
                text = composition.SUSPEND_LINE.sub("  suspend: true", text)
                text = composition.READY_LINE.sub("    deploymentReady: false", text)
            (target / name).write_text(text)
            relative = f"kubernetes/websites/{slug}/{name}"
            normalized, _, _ = composition.normalized_manifest(
                (target / name).read_bytes(), name == "source.yaml", True
            )
            shapes[relative] = hashlib.sha256(normalized).hexdigest()
        shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
        composition.check(self.root)
        return slug

    def test_mpx_public_bundles_differ_only_in_two_version_annotations(self):
        composition.check(self.root)
        base = self.root / "mpx"
        self.assertEqual({p.name for p in base.iterdir()}, {"0.3.0", "0.4.0"})
        for version in ("0.3.0", "0.4.0"):
            directory = base / version
            self.assertEqual({p.name for p in directory.iterdir()}, {"library.yaml", "kustomization.yaml"})
            self.assertEqual((directory / "kustomization.yaml").read_bytes(),
                             b"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n"
                             b"resources:\n  - library.yaml\n")
            manifest = (directory / "library.yaml").read_bytes()
            self.assertTrue(manifest.startswith(b"---\n# Source: mpx/templates/deployment.yaml\n"
                                                b"apiVersion: apps/v1\nkind: Deployment\n"))
            self.assertEqual(manifest.count(b"---\n"), 1)
            self.assertEqual(manifest.count(b'image: "localhost/mpx@sha256:' + b"0" * 64 + b'"\n'), 1)
            self.assertIn(b"imagePullPolicy: Never\n", manifest)
            self.assertNotIn(b"NetworkPolicy", manifest)
            self.assertEqual(manifest.count(f'mpx.local/version: "{version}"'.encode()), 2)
        forward = (base / "0.4.0/library.yaml").read_bytes()
        self.assertEqual(forward.replace(b'mpx.local/version: "0.4.0"', b'mpx.local/version: "0.3.0"'),
                         (base / "0.3.0/library.yaml").read_bytes())

    def test_mpx_checks_exact_bytes_in_both_directions(self):
        for version in ("0.3.0", "0.4.0"):
            directory = self.root / "mpx" / version
            deployment = directory / "library.yaml"
            kustomization = directory / "kustomization.yaml"
            original, local = deployment.read_bytes(), kustomization.read_bytes()
            for path, changed in (
                (deployment, original.replace(b"0" * 64, b"a" * 64)),
                (deployment, original.replace(b"Never", b"Always")),
                (deployment, original.replace(b"replicas: 1", b"replicas: 2")),
                (deployment, original + b"---\nkind: NetworkPolicy\n"),
                (deployment, original.rstrip()),
                (kustomization, local + b"  - other.yaml\n"),
                (kustomization, local + b"images: []\n"),
                (kustomization, local.replace(b"library.yaml", b"../library.yaml")),
                (kustomization, local.replace(b"\n", b"\r\n")),
            ):
                with self.subTest(version=version, name=path.name):
                    before = path.read_bytes()
                    self.assertNotEqual(before, changed)
                    path.write_bytes(changed)
                    with self.assertRaisesRegex(ValueError, "reviewed bytes"):
                        composition.check(self.root)
                    path.write_bytes(before)
        composition.check(self.root)

    def test_mpx_excludes_other_releases_extra_entries_and_missing_inputs(self):
        root = self.root / "mpx"
        for relative in ("0.5.0", "latest", "0.3.0/nested", "0.4.0/.hidden"):
            entry = root / relative
            entry.mkdir()
            with self.assertRaisesRegex(ValueError, "MPX directory"):
                composition.check(self.root)
            entry.rmdir()
        for relative in ("kustomization.yaml", "0.4.0/policy.yaml", "0.3.0/.env"):
            extra = root / relative
            extra.touch()
            with self.assertRaisesRegex(ValueError, "MPX directory"):
                composition.check(self.root)
            extra.unlink()
        for relative in ("0.3.0", "0.4.0/library.yaml", "0.3.0/kustomization.yaml"):
            entry = root / relative
            saved = entry.rename(self.root / "saved")
            with self.assertRaisesRegex(ValueError, "MPX directory"):
                composition.check(self.root)
            saved.rename(entry)

    def test_mpx_refuses_symlinks_even_to_identical_inputs(self):
        for relative in ("mpx", "mpx/0.3.0", "mpx/0.4.0", "mpx/0.4.0/library.yaml",
                         "mpx/0.3.0/kustomization.yaml"):
            with self.subTest(relative=relative):
                path = self.root / relative
                target = path.rename(self.root / "target")
                path.symlink_to(target)
                try:
                    with self.assertRaisesRegex(ValueError, "MPX"):
                        composition.check(self.root)
                finally:
                    path.unlink()
                    target.rename(path)

    def test_mpx_refuses_wrong_types_before_reading(self):
        path = self.root / "mpx/0.3.0/library.yaml"
        path.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "non-executable MPX"):
            composition.check(self.root)
        path.unlink()
        path.mkdir()
        with self.assertRaisesRegex(ValueError, "non-executable MPX"):
            composition.check(self.root)
        path.rmdir()
        os.mkfifo(path)
        original = Path.read_bytes

        def guarded_read(candidate):
            self.assertNotEqual(candidate, path, "opened FIFO")
            return original(candidate)

        with patch.object(Path, "read_bytes", guarded_read):
            with self.assertRaisesRegex(ValueError, "non-executable MPX"):
                composition.check(self.root)

    def test_mpx_cannot_enter_composition_even_as_a_repinned_pending_application(self):
        selections, receipt = composition.check(self.root)
        self.assertNotIn("mpx", selections)
        self.assertNotIn("mpx", receipt["records"])
        for mapping in (composition.APPLICATIONS, composition.PENDING_APPLICATIONS,
                        composition.NAMESPACES):
            for entry in ({"mpx": "other"}, {"other": "MPX"}):
                with self.subTest(entry=entry), patch.dict(mapping, entry):
                    with self.assertRaisesRegex(ValueError, "outside the chart inventory"):
                        composition.check(self.root)
        with self.assertRaisesRegex(ValueError, "outside the chart inventory"):
            self.pending_application("mpx")

    def test_the_two_maps_are_disjoint_and_the_boundary_covers_both(self):
        self.assertEqual(
            set(composition.APPLICATIONS) & set(composition.PENDING_APPLICATIONS), set()
        )
        slug = self.pending_application()
        self.assertEqual(
            set(composition.APPLICATIONS) & set(composition.PENDING_APPLICATIONS), set()
        )
        selections, receipt = composition.check(self.root)
        # The positive control the rest of this block needs: a pending
        # application contributes NO selection and NO receipt record, and the
        # three active applications are untouched by its presence.
        self.assertEqual(set(selections), set(composition.APPLICATIONS))
        self.assertEqual(set(receipt["records"]), set(composition.APPLICATIONS))
        self.assertNotIn(slug, selections)
        self.assertNotIn(slug, receipt["records"])

    def test_the_declared_application_repository_is_load_bearing(self):
        """The map VALUE must change an outcome, or it is documentation.

        Review finding: `PENDING_APPLICATIONS = {"obsync": "obsync"}` was
        documented as slug -> application repository while nothing read the
        value, so `{"obsync": "foreign-publisher"}` left the suite green. The
        active map's value is bound by the receipt's signer comparison; a
        pending application has no receipt record, so the same derivation is
        checked against the manifest's own publisher subject instead.

        Both maps are exercised here, because a rule that only fired on pending
        input would let the active binding rot unnoticed. The pending half is a
        declared fixture rather than whatever happens to be pending today, so
        emptying the map cannot quietly retire it.
        """

        self.pending_application()
        for attribute in ("APPLICATIONS", "PENDING_APPLICATIONS"):
            declared = getattr(composition, attribute)
            for slug, repository in sorted(declared.items()):
                with self.subTest(map=attribute, slug=slug):
                    original = dict(declared)
                    try:
                        declared[slug] = "foreign-publisher"
                        # Two readings derive from this value now: the matcher
                        # closure, which reaches it first, and the identity
                        # binding behind it. Either firing proves the point.
                        with self.assertRaisesRegex(
                            ValueError,
                            "declared application repository|is not the reviewed matcher",
                        ):
                            composition.check(self.root)
                    finally:
                        declared.clear()
                        declared.update(original)
        composition.check(self.root)

    def test_the_identity_binding_holds_on_its_own_and_not_only_behind_the_matcher(self):
        """Two guards reach the same conclusion; only one of them is exercised.

        Through `check`, a substituted publisher is refused by the matcher-list
        closure BEFORE the identity binding reads it, so deleting the binding's
        subject comparison leaves the whole suite green — a surviving mutant,
        and the kind of redundancy that quietly stops being redundant when one
        of the two is refactored. The binding is therefore exercised directly:
        both halves of the declaration must decide an outcome by themselves.
        """

        payload = (self.root / "kubernetes/websites/obsync/source.yaml").read_bytes()
        composition.identity_errors(payload, "obsync", "obsync")
        with self.assertRaisesRegex(ValueError, "publisher identity is not the declared"):
            composition.identity_errors(payload, "obsync", "foreign-publisher")
        with self.assertRaisesRegex(ValueError, "chart repository is not the declared"):
            composition.identity_errors(payload, "foreign-slug", "obsync")

    def test_a_substituted_identity_survives_a_re_pin_and_is_still_refused(self):
        """The bypass the byte pins cannot see, which is why this check exists.

        Editing a manifest alone already fails its shape pin. The realistic
        attempt is a substituted chart repository or publisher subject
        committed TOGETHER with a re-pinned hash: self-consistent bytes, and a
        lie about which repository publishes this application. Each mutation
        below is therefore re-pinned before `check` runs, so the pin passes and
        the identity binding is the only thing left standing.
        """

        shapes_path = self.root / "policies/manifest-shapes.json"
        self.pending_application()
        for slug in sorted({**composition.APPLICATIONS, **composition.PENDING_APPLICATIONS}):
            relative = f"kubernetes/websites/{slug}/source.yaml"
            path = self.root / relative
            original, original_shapes = path.read_text(), shapes_path.read_text()
            pending = slug in composition.PENDING_APPLICATIONS
            url = composition.URL_LINE.findall(original)[0]
            subject = composition.SUBJECT_LINE.findall(original)[0]
            for label, before, after, expected in (
                ("foreign chart repository", url,
                 "oci://ghcr.io/snaraj/charts/foreign", "chart repository is not the declared"),
                # The matcher-list closure reaches these first now, and says so
                # by naming the list rather than the declaration. Both readings
                # are kept: the closure is positional and exact, the identity
                # binding derives the same subject from the declared repository.
                ("foreign publisher", subject,
                 subject.replace("release-publisher", "foreign-publisher"),
                 "publisher identity is not the declared|is not the reviewed matcher"),
                # An unescaped dot matches ANY character, so `naranjoXonline`
                # would verify against a subject that reads identical.
                ("unescaped dot", subject, subject.replace("\\.", "."),
                 "publisher identity is not the declared|is not the reviewed matcher"),
                ("unanchored subject", subject, subject.rstrip("$"),
                 "publisher identity is not the declared|is not the reviewed matcher"),
            ):
                if before == after:
                    continue
                with self.subTest(slug=slug, mutation=label):
                    path.write_text(original.replace(before, after))
                    shapes = json.loads(original_shapes)
                    normalized, _, _ = composition.normalized_manifest(
                        path.read_bytes(), True, pending
                    )
                    shapes[relative] = hashlib.sha256(normalized).hexdigest()
                    shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
                    with self.assertRaisesRegex(ValueError, expected):
                        composition.check(self.root)
                path.write_text(original)
                shapes_path.write_text(original_shapes)
        composition.check(self.root)

    def test_composition_cannot_ask_for_a_second_pod(self):
        """`ReadWriteOnce` is node exclusion, so this is not the writer boundary.

        It is the one part of that boundary this repository holds: no values
        block may ASK for a second Pod. Two review rounds bypassed the earlier
        versions of this guard — first a quoted key past a raw-text regex, then
        tags, complex keys, escapes and flow collections past a hand-rolled
        scanner. This gate has no YAML parser (`make check` is stdlib Python and
        invokes neither helm nor yq), so it no longer guesses: it admits a
        closed grammar and REFUSES everything else, valid YAML included.

        Every mutation is RE-PINNED before `check` runs, so the byte hash is out
        of the equation and only the guard is under test. Both refusal messages
        are accepted, because which one fires is a property of the form: a
        spelling inside the grammar is caught by the key set, and one outside it
        is caught by the grammar itself.
        """

        shapes_path = self.root / "policies/manifest-shapes.json"
        refusal = (
            "replica count or rollout strategy"
            "|refuses to guess at"
            "|outside the closed grammar"
            "|bare, unquoted, untagged spelling"
            "|exactly one values key"
            "|no bare spec.values block"
        )
        # Inside the grammar: caught by the key set.
        plain = (
            "    replicas: 2",
            "    replicaCount: 2",
            "    strategy: RollingUpdate",
            "    updateStrategy: RollingUpdate",
            "    deployment:\n      replicas: 2",
        )
        # Outside it: caught by the grammar. Every form the review listed.
        hostile = (
            '    "replicas": 2',
            "    'replicas': 2",
            '    "replic\\x61s": 2',
            "    !!str replicas: 2",
            "    ? replicas\n    : 2",
            "    deployment: {replicas: 2}",
            "    deployment: [replicas: 2]",
            "    REPLICAS: 2",
            "    replicas: &anchor 2",
            "    replicas: 2 # inline",
        )
        self.pending_application()
        for slug in sorted({**composition.APPLICATIONS, **composition.PENDING_APPLICATIONS}):
            relative = f"kubernetes/websites/{slug}/release.yaml"
            path = self.root / relative
            original, original_shapes = path.read_text(), shapes_path.read_text()
            pending = slug in composition.PENDING_APPLICATIONS

            def repin_and_expect(mutated_text, label):
                path.write_text(mutated_text)
                shapes = json.loads(original_shapes)
                normalized, _, _ = composition.normalized_manifest(
                    path.read_bytes(), False, pending
                )
                shapes[relative] = hashlib.sha256(normalized).hexdigest()
                shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
                with self.subTest(slug=slug, mutation=label):
                    with self.assertRaisesRegex(ValueError, refusal):
                        composition.check(self.root)
                path.write_text(original)
                shapes_path.write_text(original_shapes)

            for addition in plain + hostile:
                repin_and_expect(
                    original.rstrip("\n") + "\n" + addition + "\n", addition.strip()
                )

            # Quoting the OUTER key made the block vanish from the previous
            # scanner while the consumer still resolved `.spec.values.replicas`.
            # A missing block is refused rather than treated as nothing to check.
            for quoted in ('  "values":', "  'values':", "  !!map values:"):
                repin_and_expect(
                    original.replace("  values:", quoted, 1).rstrip("\n")
                    + "\n    replicas: 2\n",
                    quoted.strip(),
                )

            # The sibling that must stay admissible: a guard that refused the
            # reviewed tree would be broken rather than stricter.
            self.assertIn("      strategy: rollback", original)
        composition.check(self.root)

    def test_a_decoy_document_cannot_answer_for_the_release_it_shadows(self):
        """The inventory closes files, so the guard has to close objects itself.

        Review round 4: a two-document release whose real HelmRelease spells its
        outer key `"values"` and carries `replicas: 2`, followed by a decoy whose
        bare `values:` is the only one a file-wide scan finds. Every field-level
        guard reported the decoy while the consumer resolved the primary, and
        `check` accepted. Closure now runs outside in — one document, then the
        exact top-level keys, then the exact kind, name and namespace — so a
        decoy is refused for naming the wrong thing before any field is read.

        Each fixture is RE-PINNED before `check` runs, so nothing here is caught
        by the byte hash, and each names what was closed. Every ACTIVE
        application is a subject: document closure is a general rule, and the
        decoy it refuses is written against a real reconciled release rather
        than against whichever slug happens to be pending.
        """

        shapes_path = self.root / "policies/manifest-shapes.json"
        for slug in sorted(composition.APPLICATIONS):
            namespace = composition.NAMESPACES[slug]
            relative = f"kubernetes/websites/{slug}/release.yaml"
            path = self.root / relative
            original, original_shapes = path.read_text(), shapes_path.read_text()

            decoy = f"""---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: {slug}-values-guard
  "namespace": {namespace}
spec:
  "suspend": false
  "serviceAccountName": helm-reconciler
  chartRef:
    kind: OCIRepository
    "name": {slug}-chart
  values:
    deploymentReady: false
"""
            # The escape is the point: `"valu\\x65s"` is neither a bare key nor
            # a quoted spelling of one, so the round-3 scanner skipped it, found
            # the decoy's bare `values:`, and reported a block the consumer
            # never reads.
            escaped = '  "valu' + chr(92) + 'x65s":'
            primary = original.replace("  values:", escaped + "\n    replicas: 2", 1)
            two_documents = primary + decoy

            # The decoy is what a file-wide scan would have read, and on its own
            # it asks for nothing: only document closure catches this file.
            self.assertIn(escaped, two_documents)
            self.assertIn("\n  values:\n    deploymentReady:", decoy)
            self.assertNotIn(
                "replicas",
                "\n".join(line for line in decoy.splitlines() if line.startswith("    ")),
            )

            fixtures = (
                ("the reviewer's two-document decoy", two_documents,
                 "exactly one YAML document"),
                ("a document terminator", original.rstrip("\n") + "\n...\n",
                 "exactly one YAML document"),
                ("a YAML directive", "%YAML 1.2\n" + original,
                 "a YAML directive is outside the closed document form"),
                ("a second top-level spec", original.rstrip("\n") + "\nspec:\n  suspend: true\n",
                 "duplicate top-level key spec"),
                ("a second values key", original.replace(
                    "  values:", "  values:\n    deploymentReady: false\n  values:", 1),
                 "duplicate spec key values|exactly one values key"),
                ("an unexpected top-level key", original.rstrip("\n") + "\nstatus:\n  observed: true\n",
                 "exact top-level keys of a HelmRelease"),
                ("the wrong kind", original.replace("kind: HelmRelease", "kind: HelmChart", 1),
                 "does not name a helm.toolkit.fluxcd.io/v2 HelmRelease"),
                ("the wrong namespace", original.replace(
                    f"  namespace: {namespace}", "  namespace: kube-system", 1),
                 f"does not name {namespace}/{slug}"),
                ("a quoted metadata name", original.replace(
                    f"  name: {slug}\n", f'  "name": {slug}\n', 1),
                 "metadata key is not a bare, unquoted, untagged spelling"),
            )
            for label, mutated, expected in fixtures:
                path.write_text(mutated)
                shapes = json.loads(original_shapes)
                normalized, _, _ = composition.normalized_manifest(path.read_bytes(), False, False)
                shapes[relative] = hashlib.sha256(normalized).hexdigest()
                shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
                with self.subTest(slug=slug, fixture=label):
                    with self.assertRaisesRegex(ValueError, expected):
                        composition.check(self.root)
                path.write_text(original)
                shapes_path.write_text(original_shapes)
        composition.check(self.root)

    def test_a_spec_key_the_reviewed_manifest_does_not_carry_is_refused(self):
        """The envelope was closed while the `spec` key set was still open.

        A HelmRelease can ask for a second Pod with no values key at all:
        `postRenderers` patches the rendered Deployment after Helm is done,
        `valuesFrom` reads a ConfigMap this closed file set does not hold, and
        `targetNamespace` moves the release out of the namespace the rest of
        this composition is written for. The same shape holds for the other
        kinds — an `ingress` rule beside `podSelector` opens what default-deny
        closes, a Kustomization `patches` list edits every rendered object, and
        an OCIRepository `secretRef` changes who fetches the chart.

        So `spec` carries exactly the keys the reviewed manifest carries, by
        equality. Each fixture is RE-PINNED before `check` runs, and every
        ACTIVE application is a subject: an unclosed `spec` on a reconciled
        release is the case that matters, not one on a suspended placeholder.
        """

        shapes_path = self.root / "policies/manifest-shapes.json"

        def refuse(slug, name, mutate, expected, label):
            relative = f"kubernetes/websites/{slug}/{name}"
            path = self.root / relative
            original, shapes_source = path.read_text(), shapes_path.read_text()
            path.write_text(mutate(original))
            shapes = json.loads(shapes_source)
            normalized, _, _ = composition.normalized_manifest(
                path.read_bytes(), name == "source.yaml", False
            )
            shapes[relative] = hashlib.sha256(normalized).hexdigest()
            shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
            with self.subTest(slug=slug, fixture=label):
                with self.assertRaisesRegex(ValueError, expected):
                    composition.check(self.root)
            path.write_text(original)
            shapes_path.write_text(shapes_source)

        post_renderers = (
            "  postRenderers:\n"
            "    - kustomize:\n"
            "        patches:\n"
            "          - target:\n"
            "              kind: Deployment\n"
            "            patch: |\n"
            "              - op: replace\n"
            "                path: /spec/replicas\n"
            "                value: 2\n"
        )
        for slug in sorted(composition.APPLICATIONS):
            # Nothing in this file ASKS for a second Pod through values, so spec
            # closure is the only thing between the patch and the rendered
            # object. Read the way the guard reads — the closed values block, not
            # the file: a comment may discuss replicas, and one of these files
            # does, but a comment cannot ask for a Pod.
            payload = (self.root / f"kubernetes/websites/{slug}/release.yaml").read_bytes()
            spec_lines = composition.manifest_envelope(
                payload, "release.yaml", slug, composition.APPLICATIONS[slug])
            values = composition.parse_values_block(composition.values_body(spec_lines))
            self.assertFalse({key.casefold() for key in values} & composition.SECOND_POD_KEYS)
            elsewhere = sorted(set(composition.APPLICATIONS) - {slug})[0]

            for name, mutate, expected, label in (
                ("release.yaml", lambda text: text.rstrip("\n") + "\n" + post_renderers,
                 "postRenderers is not a spec key of the reviewed HelmRelease",
                 "postRenderers patching replicas"),
                ("release.yaml", lambda text: text.rstrip("\n")
                 + "\n  valuesFrom:\n    - kind: ConfigMap\n      name: overrides\n",
                 "valuesFrom is not a spec key of the reviewed HelmRelease",
                 "valuesFrom naming a ConfigMap"),
                ("release.yaml", lambda text: text.rstrip("\n") + "\n  targetNamespace: kube-system\n",
                 "targetNamespace is not a spec key of the reviewed HelmRelease",
                 "targetNamespace"),
                # The suspend line is removed by its own pattern rather than by
                # a literal, because its VALUE differs between an active release
                # and a pending one and a literal would silently match neither.
                ("release.yaml", lambda text: composition.SUSPEND_LINE.sub("", text, count=1),
                 "missing spec keys of the reviewed HelmRelease: suspend",
                 "a removed spec key"),
                ("default-deny.yaml", lambda text: text.rstrip("\n")
                 + "\n  ingress:\n    - {}\n",
                 "ingress is not a spec key of the reviewed NetworkPolicy",
                 "an allow-all ingress rule"),
                ("source.yaml", lambda text: text.rstrip("\n")
                 + "\n  secretRef:\n    name: registry-credential\n",
                 "secretRef is not a spec key of the reviewed OCIRepository",
                 "a registry credential"),
                ("kustomization.yaml", lambda text: text.rstrip("\n")
                 + "\npatches:\n  - path: replicas.yaml\n",
                 "does not carry the exact top-level keys of a Kustomization",
                 "a Kustomization patches list"),
                ("kustomization.yaml", lambda text: text.rstrip("\n") + "\n  - extra.yaml\n",
                 "does not compose exactly the other files of this application",
                 "a fifth resource"),
                ("kustomization.yaml",
                 lambda text: text.replace("  - source.yaml", f"  - ../{elsewhere}/source.yaml", 1),
                 "resources entry is not a composed manifest of this application",
                 "a resource outside this application"),
            ):
                refuse(slug, name, mutate, expected, label)
        composition.check(self.root)

    def test_a_fetch_path_field_the_reviewed_manifest_does_not_carry_is_refused(self):
        """Depth-2 closure left the three fields that decide WHAT is fetched.

        Two survivors were run before this closure existed and both were
        admitted with a re-pinned shape hash: `ref.tag` beside the pinned
        digest, and a `layerSelector.mediaType` that no longer selects a Helm
        chart. `chartRef.namespace` is the third: it points the release at
        another namespace's source. The values path is closed by the grammar and
        the identity path by the identity binding, so this is the fetch path,
        and it is three keys - closed by exact key set and exact value. Every
        ACTIVE application is a subject, because a moved fetch path only matters
        where something fetches.
        """

        shapes_path = self.root / "policies/manifest-shapes.json"

        def refuse(slug, name, before, after, expected, label):
            relative = f"kubernetes/websites/{slug}/{name}"
            path = self.root / relative
            original, shapes_source = path.read_text(), shapes_path.read_text()
            self.assertEqual(original.count(before), 1)
            path.write_text(original.replace(before, after, 1))
            shapes = json.loads(shapes_source)
            normalized, _, _ = composition.normalized_manifest(
                path.read_bytes(), name == "source.yaml", False
            )
            shapes[relative] = hashlib.sha256(normalized).hexdigest()
            shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
            with self.subTest(slug=slug, fixture=label):
                with self.assertRaisesRegex(ValueError, expected):
                    composition.check(self.root)
            path.write_text(original)
            shapes_path.write_text(shapes_source)

        digest = "    digest: sha256:"
        for slug in sorted(composition.APPLICATIONS):
            for name, before, after, expected, label in (
                ("source.yaml", digest, "    tag: latest\n" + digest,
                 "tag is not a spec.ref field of the reviewed OCIRepository",
                 "ref.tag beside the digest"),
                ("source.yaml", digest, "    semver: '>=0.1.0'\n" + digest,
                 "semver is not a spec.ref field of the reviewed OCIRepository",
                 "ref.semver beside the digest"),
                ("source.yaml", "    mediaType: application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                 "    mediaType: application/octet-stream",
                 "spec.layerSelector.mediaType is not the reviewed",
                 "a layer selector that selects no chart"),
                ("source.yaml", "    operation: copy", "    operation: extract",
                 "spec.layerSelector.operation is not the reviewed copy",
                 "layerSelector.operation away from the reviewed copy"),
                ("release.yaml", f"    name: {slug}-chart",
                 f"    name: {slug}-chart\n    namespace: kube-system",
                 "namespace is not a spec.chartRef field of the reviewed HelmRelease",
                 "chartRef.namespace"),
                ("release.yaml", "    kind: OCIRepository", "    kind: HelmRepository",
                 "spec.chartRef.kind is not the reviewed OCIRepository",
                 "chartRef.kind"),
            ):
                refuse(slug, name, before, after, expected, label)
        composition.check(self.root)

    def test_a_second_signer_matcher_cannot_be_smuggled_beside_the_reviewed_one(self):
        """Flux ORs the matchers, so a permissive one admits any keyless signer.

        Round 5: `- {issuer: '.*', subject: '.*'}` appended under
        `matchOIDCIdentity`, re-pinned, and `check` returned success — the
        identity binding reads the reviewed `subject:` line and asserts the match
        list equals one entry, so a matcher in a form that regex does not match
        is invisible to it. The list is now closed WHOLE: its body is exactly the
        two reviewed lines, compared with indentation, dash and value, so the
        reviewed matcher being present proves nothing on its own.

        Each fixture is RE-PINNED before `check` runs, and every ACTIVE
        application is a subject. That is the repair for a review finding of its
        own: while this ran only against a pending application, emptying the
        pending map skipped it, and the whole suite stayed green with
        `reviewed_matcher_errors` deleted from `scripts/validate.py`. A guard
        over the signer list of three reconciled sources cannot be covered by a
        test that runs only when a fourth, suspended one happens to exist.
        """

        shapes_path = self.root / "policies/manifest-shapes.json"
        for slug in sorted(composition.APPLICATIONS):
            relative = f"kubernetes/websites/{slug}/source.yaml"
            path = self.root / relative
            original, shapes_source = path.read_text(), shapes_path.read_text()
            subject = original[original.index("        subject: "):].splitlines()[0]
            # Another declared application's publisher, derived from the map so
            # this is a real substitution rather than a typo.
            elsewhere = sorted(set(composition.APPLICATIONS) - {slug})[0]
            foreign = "        subject: " + composition.publisher_subject(
                "snaraj/" + composition.APPLICATIONS[elsewhere])

            def refuse(mutated, expected, label, path=path, relative=relative,
                       original=original, shapes_source=shapes_source, slug=slug):
                path.write_text(mutated)
                shapes = json.loads(shapes_source)
                normalized, _, _ = composition.normalized_manifest(path.read_bytes(), True, False)
                shapes[relative] = hashlib.sha256(normalized).hexdigest()
                shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
                with self.subTest(slug=slug, fixture=label):
                    with self.assertRaisesRegex(ValueError, expected):
                        composition.check(self.root)
                path.write_text(original)
                shapes_path.write_text(shapes_source)

            # The reviewer's own case: the reviewed matcher is left untouched, so
            # only a whole-list closure can catch this file.
            smuggled = original.replace(
                subject + "\n", subject + "\n      - {issuer: '.*', subject: '.*'}\n", 1)
            self.assertIn(subject, smuggled)
            self.assertIn("      - issuer: ", smuggled)

            for mutated, expected, label in (
                (smuggled, "admits a second matcher", "the reviewer's flow-style second matcher"),
                (original.replace(subject + "\n", subject + "\n" + subject.replace(
                    "        subject: ", "      - issuer: ") + "\n" + subject + "\n", 1),
                 "admits a second matcher", "a second block-form matcher"),
                (original.replace(subject, "        subject: >-\n          ^https://github\\.com/.*$", 1),
                 "is not the reviewed matcher", "a folded multiline subject"),
                (original.replace("      - issuer: ^https", "      - issuer: ^http://token", 1),
                 "is not the reviewed matcher", "a changed issuer"),
                (original.replace(subject, foreign, 1),
                 "is not the reviewed matcher", "another application's publisher"),
                (original.replace("    provider: cosign", "    provider: keyless", 1),
                 "spec.verify.provider is not the reviewed cosign", "provider: keyless"),
                (original.replace("    provider: cosign",
                                  "    secretRef:\n      name: registry\n    provider: cosign", 1),
                 "secretRef is not a spec.verify field of the reviewed OCIRepository",
                 "an extra verify key"),
                (original.replace("      - issuer: ^https", "#     - issuer: ^https", 1).replace(
                    subject, "#" + subject[1:], 1),
                 "is missing the reviewed matcher", "matchOIDCIdentity emptied"),
            ):
                refuse(mutated, expected, label)
        composition.check(self.root)

    def test_an_application_cannot_be_active_and_pending_at_once(self):
        """The overlap guard, exercised directly against a declared fixture.

        Review finding: deleting this guard left the suite green, because
        nothing constructed the overlap it refuses. An application in both maps
        would be checked under the pending rules and ALSO acquire a receipt
        record, which is exactly the reserved place the pending state exists to
        prevent.
        """

        slug = self.pending_application()
        composition.APPLICATIONS[slug] = slug
        try:
            with self.assertRaisesRegex(ValueError, "active and pending at once"):
                composition.check(self.root)
        finally:
            del composition.APPLICATIONS[slug]
        composition.check(self.root)

    def pending_subjects(self):
        """Every pending application: the declared ones and the fixture.

        The fixture keeps these rules from passing vacuously once the declared
        map empties again; the declared entries keep them bound to the real
        manifests rather than to a copy.
        """

        fixture = self.pending_application()
        subjects = sorted(composition.PENDING_APPLICATIONS)
        self.assertIn(fixture, subjects)
        return subjects

    def write_repinned(self, slug, name, text, pending):
        """Write a mutation together with a regenerated shape pin for it."""

        relative = f"kubernetes/websites/{slug}/{name}"
        (self.root / relative).write_text(text)
        shapes_path = self.root / "policies/manifest-shapes.json"
        shapes = json.loads(shapes_path.read_text())
        normalized, _, _ = composition.normalized_manifest(text.encode(), name == "source.yaml", pending)
        shapes[relative] = hashlib.sha256(normalized).hexdigest()
        shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")

    def test_a_pending_selection_may_be_the_sentinel_and_nothing_else(self):
        """Refused alone AND with a pin regenerated as if the slug were active."""

        shapes_path = self.root / "policies/manifest-shapes.json"
        for slug in self.pending_subjects():
            path = self.root / "kubernetes/websites" / slug / "source.yaml"
            original, shapes_source = path.read_text(), shapes_path.read_text()
            self.assertIn(composition.SENTINEL_DIGEST, original)
            for replacement in ("sha256:" + "1" * 64, "sha256:" + "a" * 64):
                mutated = original.replace(composition.SENTINEL_DIGEST, replacement)
                for repinned in (False, True):
                    with self.subTest(slug=slug, digest=replacement, repinned=repinned):
                        if repinned:
                            self.write_repinned(slug, "source.yaml", mutated, False)
                        else:
                            path.write_text(mutated)
                        with self.assertRaisesRegex(ValueError, "must select the sentinel digest"):
                            composition.check(self.root)
                    path.write_text(original)
                    shapes_path.write_text(shapes_source)
        composition.check(self.root)

    def test_an_active_selection_may_be_anything_but_the_sentinel(self):
        """The inverse arm, so neither rule can be deleted without a red run."""

        for slug in sorted(composition.APPLICATIONS):
            path = self.root / "kubernetes/websites" / slug / "source.yaml"
            original = path.read_text()
            digest = composition.DIGEST_LINE.findall(original)[0]
            path.write_text(original.replace(digest, composition.SENTINEL_DIGEST))
            with self.subTest(slug=slug):
                with self.assertRaisesRegex(ValueError, "invalid or unresolved"):
                    composition.check(self.root)
            path.write_text(original)
        composition.check(self.root)

    def test_a_pending_release_must_stay_suspended_and_not_ready(self):
        shapes_path = self.root / "policies/manifest-shapes.json"
        for slug in self.pending_subjects():
            path = self.root / "kubernetes/websites" / slug / "release.yaml"
            original, shapes_source = path.read_text(), shapes_path.read_text()
            for before, after in (
                ("  suspend: true", "  suspend: false"),
                ("    deploymentReady: false", "    deploymentReady: true"),
            ):
                self.assertEqual(original.count(before), 1)
                for repinned in (False, True):
                    with self.subTest(slug=slug, mutation=after, repinned=repinned):
                        mutated = original.replace(before, after)
                        if repinned:
                            self.write_repinned(slug, "release.yaml", mutated, True)
                        else:
                            path.write_text(mutated)
                        with self.assertRaisesRegex(ValueError, "suspended and not ready"):
                            composition.check(self.root)
                    path.write_text(original)
                    shapes_path.write_text(shapes_source)
        composition.check(self.root)

    def test_hospedajedonlolo_is_active(self):
        """The activation decision (issue #86), read back from the manifests as literals.

        Nothing below is derived from the validator, so a derivation that moved
        together with a regenerated pin still disagrees with this test. The
        selected release is not pinned: the promoter changes only the selection
        fields and the acquisition receipt, and `composition.check` verifies
        them as for every active application (issue #102). The default-deny
        policy is asserted here because its contents are otherwise held only by
        the byte pin.
        """

        slug, repository = "hospedajedonlolo-com", "hospedajedonlolo.com"
        self.assertEqual(composition.APPLICATIONS.get(slug), repository)
        self.assertNotIn(slug, composition.PENDING_APPLICATIONS)
        self.assertEqual(composition.NAMESPACES.get(slug), slug)
        directory = self.root / "kubernetes/websites" / slug
        source = (directory / "source.yaml").read_text()
        versions = composition.VERSION_LINE.findall(source)
        digests = composition.DIGEST_LINE.findall(source)
        self.assertEqual((len(versions), len(digests)), (1, 1))
        self.assertEqual(composition.URL_LINE.findall(source),
                         ["oci://ghcr.io/snaraj/charts/hospedajedonlolo-com"])
        self.assertEqual(composition.SUBJECT_LINE.findall(source), [
            r"^https://github\.com/snaraj/hospedajedonlolo\.com"
            r"/\.github/workflows/release-publisher\.yml@refs/heads/main$"])
        release = (directory / "release.yaml").read_text()
        self.assertEqual(composition.SUSPEND_LINE.findall(release), ["false"])
        # Selection, unsuspension and readiness land together, paired with the
        # platform's pending-set change; the suspended reconciler is the gate.
        self.assertEqual(composition.READY_LINE.findall(release), ["true"])
        self.assertIn("\n  serviceAccountName: helm-reconciler\n", release)
        spec_lines = composition.manifest_envelope(release.encode(), "release.yaml", slug, repository)
        self.assertEqual(composition.parse_values_block(composition.values_body(spec_lines)),
                         {"deploymentReady"})
        self.assertIn("\n  podSelector: {}\n  policyTypes:\n    - Ingress\n    - Egress\n",
                      (directory / "default-deny.yaml").read_text())
        selections, receipt = composition.check(self.root)
        selected = (versions[0], digests[0])
        self.assertEqual((selections[slug].version, selections[slug].digest), selected)
        record = receipt["records"][slug]
        self.assertEqual((record["chartTag"], record["manifestDigest"]), selected)
        self.assertRegex(record["workloadImage"],
                         rf"^ghcr\.io/snaraj/hospedajedonlolo-com:v{re.escape(versions[0])}@sha256:[0-9a-f]{{64}}$")

    def test_a_pending_source_cannot_carry_another_applications_identity(self):
        """The identity tuples never couple, even with a regenerated pin.

        Every other declared application's publisher subject and chart
        repository, read from its own manifest, is substituted into each
        pending source and RE-PINNED, so the byte pin passes and only the
        matcher closure and the identity binding stand.
        """

        shapes_path = self.root / "policies/manifest-shapes.json"
        subjects = self.pending_subjects()
        declared = sorted({**composition.APPLICATIONS, **composition.PENDING_APPLICATIONS})
        refused = 0
        for slug in subjects:
            path = self.root / "kubernetes/websites" / slug / "source.yaml"
            original, shapes_source = path.read_text(), shapes_path.read_text()
            for other in sorted(set(declared) - {slug}):
                foreign = (self.root / "kubernetes/websites" / other / "source.yaml").read_text()
                for field, line, expected in (
                    ("publisher", composition.SUBJECT_LINE,
                     "is not the reviewed matcher|publisher identity is not the declared"),
                    ("chart", composition.URL_LINE, "chart repository is not the declared"),
                ):
                    before, after = line.findall(original)[0], line.findall(foreign)[0]
                    self.assertNotEqual(before, after)
                    self.assertEqual(original.count(before), 1)
                    with self.subTest(slug=slug, other=other, field=field):
                        self.write_repinned(slug, "source.yaml", original.replace(before, after), True)
                        with self.assertRaisesRegex(ValueError, expected):
                            composition.check(self.root)
                        refused += 1
                    path.write_text(original)
                    shapes_path.write_text(shapes_source)
        self.assertEqual(refused, 2 * len(subjects) * (len(declared) - 1))
        composition.check(self.root)

    def test_a_third_undeclared_directory_is_refused(self):
        """A directory nobody declared is inventory, not composition.

        Copied from an ACTIVE application, because that is what a real attempt
        would copy and because this rule must hold whether or not anything is
        pending.
        """

        extra = self.root / "kubernetes/websites/undeclared"
        extra.mkdir()
        source = self.root / "kubernetes/websites/obsync"
        for name in composition.FILES:
            (extra / name).write_bytes((source / name).read_bytes())
        with self.assertRaisesRegex(ValueError, "inventory"):
            composition.check(self.root)

    def test_a_tag_or_a_second_digest_cannot_join_a_selection(self):
        """Closed over every ACTIVE selection, and over a pending one."""

        pending = self.pending_application()
        for slug in sorted({**composition.APPLICATIONS, **composition.PENDING_APPLICATIONS}):
            path = self.root / "kubernetes/websites" / slug / "source.yaml"
            original = path.read_text()
            digest_line = "    digest: " + composition.DIGEST_LINE.findall(original)[0]
            self.assertEqual(original.count(digest_line), 1)
            if slug == pending:
                self.assertIn(composition.SENTINEL_DIGEST, digest_line)
            for label, replacement, expected in (
                ("tag beside the digest", digest_line + "\n    tag: v0.1.0",
                 "tag is not a spec.ref field"),
                ("second digest", digest_line + "\n" + digest_line,
                 "duplicate spec.ref key digest|one version and one digest"),
                ("semver range", digest_line + "\n    semver: \">=0.1.0\"",
                 "semver is not a spec.ref field"),
            ):
                with self.subTest(slug=slug, mutation=label):
                    path.write_text(original.replace(digest_line, replacement))
                    with self.assertRaisesRegex(ValueError, expected):
                        composition.check(self.root)
                path.write_text(original)
        composition.check(self.root)

    def test_a_cross_namespace_reference_is_refused_in_every_release(self):
        """Cross-namespace reach is refused wherever a release can reconcile."""

        for slug in sorted(composition.APPLICATIONS):
            path = self.root / "kubernetes/websites" / slug / "release.yaml"
            original = path.read_text()
            namespace = composition.NAMESPACES[slug]
            elsewhere = sorted(set(composition.NAMESPACES.values()) - {namespace})[0]
            account = re.findall(r"^  serviceAccountName: (\S+)$", original, re.MULTILINE)[0]
            other_account = "default-reconciler" if account != "default-reconciler" else "other"
            for before, after in (
                (f"    name: {slug}-chart", f"    name: {slug}-chart\n    namespace: {elsewhere}"),
                (f"  namespace: {namespace}", f"  namespace: {elsewhere}"),
                (f"  serviceAccountName: {account}", "  serviceAccountName: default"),
                (f"  serviceAccountName: {account}", f"  serviceAccountName: {other_account}"),
            ):
                with self.subTest(slug=slug, mutation=after):
                    self.assertEqual(original.count(before), 1)
                    path.write_text(original.replace(before, after))
                    with self.assertRaisesRegex(
                        ValueError,
                        "reviewed application boundary"
                        f"|does not name {namespace}/{slug}"
                        "|is not a spec.chartRef field of the reviewed",
                    ):
                        composition.check(self.root)
                path.write_text(original)
        composition.check(self.root)

    def test_composition_may_not_activate_storage(self):
        """Storage activation is an operator decision, never an application one.

        The chart creates CLAIMS at render time and this repository never
        renders it, so nothing here needs a claim volume or a storage object.
        A manifest that declared one would be reaching past the application
        boundary into the volume, class and node path an operator owns; the
        refusal names that rather than reporting a changed byte pin. Every
        ACTIVE application is a subject: the refusal has to hold for the
        releases that reconcile, not only for one that is suspended.
        """

        for slug in sorted(composition.APPLICATIONS):
            path = self.root / "kubernetes/websites" / slug / "release.yaml"
            original = path.read_text()
            for label, addition in (
                ("claim object", "---\napiVersion: v1\nkind: PersistentVolumeClaim\n"),
                ("storage class", "---\napiVersion: storage.k8s.io/v1\nkind: StorageClass\n"),
                ("claim volume",
                 "    volumes:\n      - persistentVolumeClaim:\n          claimName: obsync-blobs\n"),
                ("csi volume", "    volumes:\n      - csi:\n          driver: example\n"),
            ):
                with self.subTest(slug=slug, mutation=label):
                    path.write_text(original + addition)
                    with self.assertRaisesRegex(ValueError, "must not activate storage"):
                        composition.check(self.root)
                path.write_text(original)
        composition.check(self.root)

    def test_physical_storage_is_active_with_the_exact_two_claims(self):
        path = self.root / "kubernetes/websites/obsync/release.yaml"
        source = path.read_text()
        self.assertEqual(source.count("        className: local-pie-ssd"), 2)
        self.assertEqual(composition.READY_LINE.findall(source), ["true"])
        composition.check(self.root)

    def test_repinning_cannot_disable_or_partially_replace_physical_storage(self):
        path = self.root / "kubernetes/websites/obsync/release.yaml"
        shapes_path = self.root / "policies/manifest-shapes.json"
        original, original_shapes = path.read_text(), shapes_path.read_text()
        cases = (
            ("    deploymentReady: true", "    deploymentReady: false", "must remain ready"),
            ("    deploymentReady: true", "    deploymentReady: 1", "must remain ready"),
            ("    deploymentReady: true\n", "", "must remain ready"),
            ("        className: local-pie-ssd", "        className: local-pie-ssd-reserved", "physical profile"),
            ("        className: local-pie-ssd", "        className: unknown-class", "physical profile"),
            ("      blobs:", "      blob:", "physical profile"),
            ("      journal:", "      journal: []", "physical profile"),
            ("    storage:", "    storage: []", "physical profile"),
            ("        capacity: 100Gi", "        capacity: 99Gi", "physical profile"),
            ("        size: 100Gi", "        size: 250Gi", "physical profile"),
            ("        capacity: 4Gi", "        capacity: 3Gi", "physical profile"),
            ("        size: 4Gi", "        size: 5Gi", "physical profile"),
            ("    storage:\n", "    storage:\n      mirrors: []\n", "physical profile"),
            ("        size: 4Gi", "        size: 4Gi\n        extra: []", "physical profile"),
            ("        size: 4Gi", "        size: 4Gi\n          nested: []", "physical profile"),
            ("        className: local-pie-ssd\n        size: 4Gi", "        className: other-class\n        size: 4Gi", "physical profile"),
        )
        for before, after, expected in cases:
            with self.subTest(after=after):
                self.assertIn(before, original)
                changed = original.replace(before, after, 1)
                path.write_text(changed)
                shapes = json.loads(original_shapes)
                normalized, _, _ = composition.normalized_manifest(changed.encode(), False)
                shapes["kubernetes/websites/obsync/release.yaml"] = hashlib.sha256(normalized).hexdigest()
                shapes_path.write_text(json.dumps(shapes, indent=2) + "\n")
                with self.assertRaisesRegex(ValueError, expected):
                    composition.check(self.root)
                path.write_text(original)
                shapes_path.write_text(original_shapes)
        composition.check(self.root)

    def test_complete_record_schema_is_closed_before_network_access(self):
        original = self.receipt()
        changes = (
            lambda r: r.update(extraAuthority=True),
            lambda r: r.update(arm64Digest="malformed"),
            lambda r: r.update(chartConfigDigest=7),
            lambda r: r.update(chartLayerDigest="sha256:" + "0" * 64),
            lambda r: r.update(matchingChartLayerCount=True),
            lambda r: r["chart"].update(extra=True),
            lambda r: r["release"].update(extra=True),
            lambda r: r["release"].update(sourceSha="0" * 40),
            lambda r: r["release"].update(assetDigest=[]),
            lambda r: r.update(workloadImage="foreign"),
        )
        for mutate in changes:
            receipt = json.loads(json.dumps(original))
            mutate(receipt["records"]["naranjo-online"])
            self.write_receipt(receipt)
            with self.assertRaisesRegex(ValueError, "receipt"):
                composition.check(self.root)


if __name__ == "__main__":
    unittest.main()
