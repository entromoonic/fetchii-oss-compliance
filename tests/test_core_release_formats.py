"""fetchii-core format pairs: schema 2 lock -> v3 record, schema 3 lock -> v4 record.

``tests/fixtures/fetchii-core/versions`` is a miniature versions tree. Its locks,
release manifests and records were written by the release tooling's own
generator, so the tests below compare this repository's independent renderer
with those bytes. Every digest, commit and dependency URL in the tree is made
up; only the resolver pip wheel is a real, public one.

| Version      | Lock | Record | What it is                                   |
|--------------|-----:|-------:|----------------------------------------------|
| 2026.03.10   |    2 |     v3 | release in the earlier format                |
| 2026.03.17   |    3 |     v4 | stable release with a builder overlay        |
| 2026.03.20   |    3 |     v4 | nightly release                              |
| 2026.03.25   |    3 |     v4 | reissue of 2026.03.17                        |
| 2026.03.28   |    3 |     v4 | reissue of 2026.03.10 (earlier-format base)  |
| 2026.04.02   |    3 |     v4 | reissue of the reissue 2026.03.28            |
| 2026.04.05   |    3 |     v4 | reissue of the nightly release 2026.03.20    |
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_VERSIONS = ROOT / "tests" / "fixtures" / "fetchii-core" / "versions"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


generate_index = load("core_formats_generate_index", ROOT / "scripts" / "generate_index.py")
check_compliance = load(
    "core_formats_check_compliance", ROOT / "scripts" / "check_compliance.py"
)


class CoreReleaseFormatTests(unittest.TestCase):
    legacy = "2026.03.10"
    stable = "2026.03.17"
    nightly = "2026.03.20"
    reissue = "2026.03.25"
    legacy_reissue = "2026.03.28"
    second_reissue = "2026.04.02"
    nightly_reissue = "2026.04.05"
    reissues = {
        reissue: stable,
        legacy_reissue: legacy,
        second_reissue: legacy_reissue,
        nightly_reissue: nightly,
    }
    all_versions = (
        legacy,
        stable,
        nightly,
        reissue,
        legacy_reissue,
        second_reissue,
        nightly_reissue,
    )

    # --- helpers -----------------------------------------------------------

    def fixture_lock(self, version: str) -> dict:
        raw = (FIXTURE_VERSIONS / "locks" / f"{version}.json").read_bytes()
        return json.loads(raw)

    def fixture_manifest(self, version: str) -> dict:
        raw = (FIXTURE_VERSIONS / "manifests" / f"{version}.json").read_bytes()
        return json.loads(raw)

    def fixture_record(self, version: str) -> bytes:
        return (FIXTURE_VERSIONS / f"{version}.md").read_bytes()

    def make_tree(self, root: Path) -> Path:
        for component in ("aria2", "ffmpeg"):
            (root / component / "versions").mkdir(parents=True)
        versions = root / "fetchii-core" / "versions"
        shutil.copytree(FIXTURE_VERSIONS, versions)
        return versions

    def artifact_url(self, version: str) -> str:
        return (
            "https://downloads.beamdrop.entromoonic.com/fetchii-core/"
            f"fetchii-core_macos_{version}.tar.gz"
        )

    def write_release(
        self,
        versions: Path,
        lock: dict,
        *,
        artifact_sha256: str,
        display_version: str,
    ) -> Path:
        """Write a self-consistent lock, manifest and record for ``lock``.

        The record is the canonical rendering and the manifest binds the lock
        digest, so only cross-release rules can still reject the result.
        """

        version = lock["version"]
        raw_lock = check_compliance.canonical_json_bytes(lock)
        (versions / "locks" / f"{version}.json").write_bytes(raw_lock)
        manifest = {
            "schemaVersion": 1,
            "component": "fetchii-core",
            "version": version,
            "displayVersion": display_version,
            "artifactUrl": self.artifact_url(version),
            "artifactSha256": artifact_sha256,
            "inputLockSha256": hashlib.sha256(raw_lock).hexdigest(),
        }
        (versions / "manifests" / f"{version}.json").write_bytes(
            check_compliance.canonical_json_bytes(manifest)
        )
        record = versions / f"{version}.md"
        record.write_bytes(
            check_compliance.render_core_record(
                lock,
                raw_lock,
                artifact_url=self.artifact_url(version),
                artifact_sha256=artifact_sha256,
                display_version=display_version,
            )
        )
        return record

    def lock_errors(self, value: object) -> list[str]:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "lock.json"
            path.write_bytes(check_compliance.canonical_json_bytes(value))
            return check_compliance.validate_lock(path, root=Path(temporary))

    def assert_lock_rejected(self, value: object, message: str) -> None:
        errors = self.lock_errors(value)
        self.assertTrue(any(message in error for error in errors), errors)

    def mutated(self, version: str, change) -> dict:
        value = self.fixture_lock(version)
        change(value)
        return value

    def record_errors(self, versions: Path, version: str) -> list[str]:
        return check_compliance.validate_manifest_bound_core_record(
            versions / f"{version}.md", root=versions.parents[1]
        )

    # --- the renderer reproduces the release tooling's bytes ----------------

    def test_public_renderer_reproduces_release_tooling_bytes(self) -> None:
        for version in self.all_versions:
            with self.subTest(version=version):
                lock, raw_lock = check_compliance.load_validated_lock(
                    FIXTURE_VERSIONS / "locks" / f"{version}.json"
                )
                manifest = self.fixture_manifest(version)
                rendered = check_compliance.render_core_record(
                    lock,
                    raw_lock,
                    artifact_url=manifest["artifactUrl"],
                    artifact_sha256=manifest["artifactSha256"],
                    display_version=manifest["displayVersion"],
                )
                self.assertEqual(rendered, self.fixture_record(version))

    def test_fixture_records_cover_every_v4_variant(self) -> None:
        legacy = self.fixture_record(self.legacy).decode("utf-8")
        self.assertIn("- **Schema:** `fetchii-core-record/v3`", legacy)
        self.assertIn(f"- **yt-dlp tag:** `{self.legacy}`", legacy)

        stable = self.fixture_record(self.stable).decode("utf-8")
        self.assertIn("- **Schema:** `fetchii-core-record/v4`", stable)
        self.assertIn(f"- **Release version:** `{self.stable}`", stable)
        self.assertIn(f"- **Upstream version:** `{self.stable}` (`stable`)", stable)
        self.assertIn("- **Reissue of:** none", stable)
        self.assertIn(
            f"- **Upstream release:** [yt-dlp stable {self.stable}]"
            f"(https://github.com/yt-dlp/yt-dlp/releases/tag/{self.stable})",
            stable,
        )
        self.assertIn("- **Builder overlay:** [archive](", stable)
        self.assertIn("- **Build recipe (`fetchii-core-build/v2`):**", stable)
        self.assertIn("  2. `python3 devscripts/make_lazy_extractors.py`", stable)
        self.assertIn(
            "  3. `python3 -m bundle.pyinstaller --onedir --target-architecture "
            "universal2 --runtime-hook=fetchii-overlay/fetchii_core_hooks.py`",
            stable,
        )
        self.assertNotIn("stamp_core_version", stable)
        self.assertNotIn("  4. ", stable)

        nightly = self.fixture_record(self.nightly).decode("utf-8")
        commit = self.fixture_lock(self.nightly)["source"]["commit"]
        self.assertIn(
            "- **Upstream version:** `2026.03.19.233011` (`nightly`)", nightly
        )
        self.assertIn(
            "- **Upstream release:** [yt-dlp nightly 2026.03.19.233011]"
            "(https://github.com/yt-dlp/yt-dlp-nightly-builds/releases/tag/"
            "2026.03.19.233011)",
            nightly,
        )
        self.assertIn(
            "  2. `python3 fetchii-overlay/stamp_core_version.py --version "
            "2026.03.19.233011 --channel nightly --origin "
            f"yt-dlp/yt-dlp-nightly-builds --commit {commit}`",
            nightly,
        )
        self.assertIn("  4. `python3 -m bundle.pyinstaller", nightly)

        reissue = self.fixture_record(self.reissue).decode("utf-8")
        self.assertIn(
            f"- **Reissue of:** [`{self.stable}`]({self.stable}.md); "
            "the artifact bytes are identical to that release",
            reissue,
        )
        self.assertIn(f"- **Release version:** `{self.reissue}`", reissue)
        self.assertIn(f"- **Upstream version:** `{self.stable}` (`stable`)", reissue)

        legacy_reissue = self.fixture_record(self.legacy_reissue).decode("utf-8")
        self.assertIn(
            f"- **Reissue of:** [`{self.legacy}`]({self.legacy}.md); ", legacy_reissue
        )
        self.assertIn("- **Builder overlay:** none", legacy_reissue)
        self.assertIn(
            "- **Build recipe (`fetchii-core-build/v1`):**", legacy_reissue
        )
        self.assertIn(
            "  2. `python3 -m bundle.pyinstaller --onedir --target-architecture "
            "universal2`\n",
            legacy_reissue,
        )
        self.assertNotIn("runtime-hook", legacy_reissue)
        self.assertNotIn("  3. ", legacy_reissue)

    def test_fixture_tree_passes_the_complete_record_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            versions = self.make_tree(root)
            self.assertEqual(check_compliance.generated_record_errors(root=root), [])
            for version in self.all_versions:
                with self.subTest(version=version):
                    contents = (versions / f"{version}.md").read_text(encoding="utf-8")
                    expected = (
                        "locked v3 record"
                        if version == self.legacy
                        else "locked v4 record"
                    )
                    self.assertEqual(
                        check_compliance.record_status("fetchii-core", contents),
                        expected,
                    )
                    self.assertEqual(self.record_errors(versions, version), [])
            index = generate_index.render(root=root).decode("utf-8")
            for version in self.all_versions:
                self.assertIn(
                    f"[fetchii-core {version} — corresponding-source record]"
                    f"(fetchii-core/versions/{version}.md)",
                    index,
                )

    def test_every_recorded_release_still_renders_byte_for_byte(self) -> None:
        versions = ROOT / "fetchii-core" / "versions"
        locks = sorted((versions / "locks").glob("*.json"))
        self.assertGreaterEqual(len(locks), 6)
        for lock_path in locks:
            version = lock_path.stem
            with self.subTest(version=version):
                lock, raw_lock = check_compliance.load_validated_lock(lock_path)
                manifest = json.loads(
                    (versions / "manifests" / f"{version}.json").read_bytes()
                )
                record = (versions / f"{version}.md").read_bytes()
                self.assertEqual(
                    check_compliance.render_core_record(
                        lock,
                        raw_lock,
                        artifact_url=manifest["artifactUrl"],
                        artifact_sha256=manifest["artifactSha256"],
                        display_version=manifest["displayVersion"],
                    ),
                    record,
                )
                schema = {2: "v3", 3: "v4"}[lock["schemaVersion"]]
                self.assertIn(
                    f"- **Schema:** `fetchii-core-record/{schema}`".encode("utf-8"),
                    record,
                )
                self.assertEqual(
                    check_compliance.record_status(
                        "fetchii-core", record.decode("utf-8")
                    ),
                    f"locked {schema} record",
                )

    def test_every_recorded_schema_2_release_can_be_reissued(self) -> None:
        versions = ROOT / "fetchii-core" / "versions"
        for lock_path in sorted((versions / "locks").glob("*.json")):
            base = json.loads(lock_path.read_bytes())
            if base["schemaVersion"] != 2:
                continue
            version = lock_path.stem
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                for component in ("aria2", "ffmpeg"):
                    (root / component / "versions").mkdir(parents=True)
                copied = root / "fetchii-core" / "versions"
                (copied / "locks").mkdir(parents=True)
                (copied / "manifests").mkdir()
                for relative in (
                    f"{version}.md",
                    f"locks/{version}.json",
                    f"manifests/{version}.json",
                ):
                    shutil.copyfile(versions / relative, copied / relative)
                manifest = json.loads(
                    (copied / "manifests" / f"{version}.json").read_bytes()
                )
                reissue = check_compliance.derive_core_reissue_lock(
                    base, version="2099.01.01"
                )
                self.assertEqual(reissue["buildRecipe"], "fetchii-core-build/v1")
                self.assertIsNone(reissue["overlay"])
                self.assertEqual(reissue["source"]["channel"], "stable")
                self.assertEqual(reissue["source"]["upstreamVersion"], version)
                self.write_release(
                    copied,
                    reissue,
                    artifact_sha256=manifest["artifactSha256"],
                    display_version=manifest["displayVersion"],
                )
                self.assertEqual(
                    check_compliance.generated_record_errors(root=root), []
                )

    # --- the lock schema selects the record schema --------------------------

    def test_format_pairs_cannot_be_mixed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            versions = self.make_tree(root)
            for version, before, after in (
                (self.stable, "fetchii-core-record/v4", "fetchii-core-record/v3"),
                (self.legacy, "fetchii-core-record/v3", "fetchii-core-record/v4"),
            ):
                with self.subTest(version=version):
                    record = versions / f"{version}.md"
                    canonical = record.read_bytes()
                    record.write_bytes(
                        canonical.replace(before.encode(), after.encode(), 1)
                    )
                    self.assertTrue(check_compliance.generated_record_errors(root=root))
                    record.write_bytes(canonical)
            self.assertEqual(check_compliance.generated_record_errors(root=root), [])

            # A complete record of the other format is rejected too, not just a
            # relabelled one: a schema 3 lock never accepts a v3 rendering.
            lock = self.fixture_lock(self.stable)
            manifest = self.fixture_manifest(self.stable)
            as_legacy = {
                "schemaVersion": 2,
                "component": "fetchii-core",
                "version": lock["version"],
                "source": {
                    key: value
                    for key, value in lock["source"].items()
                    if key not in {"channel", "upstreamVersion"}
                }
                | {"tag": lock["version"]},
                "toolchain": lock["toolchain"],
                "dependencies": lock["dependencies"],
            }
            raw_lock = (versions / "locks" / f"{self.stable}.json").read_bytes()
            (versions / f"{self.stable}.md").write_bytes(
                check_compliance.render_core_record(
                    as_legacy,
                    raw_lock,
                    artifact_url=manifest["artifactUrl"],
                    artifact_sha256=manifest["artifactSha256"],
                    display_version=manifest["displayVersion"],
                )
            )
            errors = self.record_errors(versions, self.stable)
            self.assertTrue(
                any("canonical lock-bound oracle" in error for error in errors), errors
            )

    def test_renderer_rejects_an_unknown_lock_schema(self) -> None:
        lock = self.fixture_lock(self.stable)
        manifest = self.fixture_manifest(self.stable)
        for schema_version in (1, 4, 3.0, True, "3", None):
            with self.subTest(schema_version=schema_version):
                lock["schemaVersion"] = schema_version
                with self.assertRaises(check_compliance.ComplianceError):
                    check_compliance.render_core_record(
                        lock,
                        b"{}\n",
                        artifact_url=manifest["artifactUrl"],
                        artifact_sha256=manifest["artifactSha256"],
                        display_version=manifest["displayVersion"],
                    )

    def test_lock_schema_version_must_be_an_exact_known_integer(self) -> None:
        for version in (self.legacy, self.stable):
            for schema_version in (1, 4, 3.0, 2.0, True, False, "3", None):
                with self.subTest(version=version, schema_version=schema_version):
                    self.assert_lock_rejected(
                        self.mutated(
                            version, lambda v: v.update(schemaVersion=schema_version)
                        ),
                        "unsupported core lock schema",
                    )
        # Swapping only the number never turns one schema into the other.
        self.assert_lock_rejected(
            self.mutated(self.legacy, lambda v: v.update(schemaVersion=3)),
            "unexpected core lock fields",
        )
        self.assert_lock_rejected(
            self.mutated(self.stable, lambda v: v.update(schemaVersion=2)),
            "unexpected core lock fields",
        )
        self.assert_lock_rejected(
            self.mutated(self.stable, lambda v: v.update(component="aria2")),
            "unsupported core lock schema",
        )
        self.assert_lock_rejected([self.fixture_lock(self.stable)], "unexpected")

    # --- schema 3 lock validation -------------------------------------------

    def test_schema_3_fixture_locks_are_accepted(self) -> None:
        for version in self.all_versions:
            with self.subTest(version=version):
                self.assertEqual(self.lock_errors(self.fixture_lock(version)), [])

    def test_schema_3_lock_requires_exact_key_sets(self) -> None:
        cases = (
            (lambda v: v.pop("reissueOf"), "unexpected core lock fields"),
            (lambda v: v.pop("overlay"), "unexpected core lock fields"),
            (lambda v: v.pop("buildRecipe"), "unexpected core lock fields"),
            (lambda v: v.update(notes="extra"), "unexpected core lock fields"),
            (lambda v: v["source"].update(tag=v["version"]), "source schema"),
            (lambda v: v["source"].pop("channel"), "source schema"),
            (lambda v: v["source"].pop("upstreamVersion"), "source schema"),
            (lambda v: v.update(source=None), "source schema"),
            (lambda v: v["overlay"].update(name="extra"), "overlay schema"),
            (lambda v: v["overlay"].pop("archiveSize"), "overlay schema"),
            (lambda v: v["toolchain"].update(extra=True), "toolchain schema"),
            (lambda v: v["dependencies"][0].update(extra=True), "dependency schema"),
            (
                lambda v: v["dependencies"][0]["artifacts"][0].update(extra=True),
                "artifact is incomplete",
            ),
        )
        for index, (change, message) in enumerate(cases):
            with self.subTest(index=index):
                self.assert_lock_rejected(self.mutated(self.stable, change), message)

    def test_schema_3_lock_validates_the_upstream_identity(self) -> None:
        rejected = (
            ("stable", "2026.03.18", "must not predate"),
            ("stable", "2027.01.01", "must not predate"),
            ("stable", "2026.03.16.233011", "YYYY.MM.DD CalVer"),
            ("stable", "2026.02.30", "real calendar date"),
            ("stable", "2026.3.16", "YYYY.MM.DD CalVer"),
            ("stable", None, "YYYY.MM.DD CalVer"),
            ("stable", 20260316, "YYYY.MM.DD CalVer"),
            ("nightly", "2026.03.18.000000", "must not predate"),
            ("nightly", "2026.03.16", "YYYY.MM.DD.HHMMSS"),
            ("nightly", "2026.03.16.2330", "YYYY.MM.DD.HHMMSS"),
            ("nightly", "2026.03.16.246000", "real time of day"),
            ("nightly", "2026.03.16.236100", "real time of day"),
            ("nightly", "2026.02.30.120000", "real calendar date"),
            ("nightly", None, "YYYY.MM.DD.HHMMSS"),
            ("master", "2026.03.16", "stable or nightly"),
            ("Stable", "2026.03.16", "stable or nightly"),
            (None, "2026.03.16", "stable or nightly"),
            (["stable"], "2026.03.16", "stable or nightly"),
        )
        for index, (channel, upstream, message) in enumerate(rejected):
            with self.subTest(index=index, channel=channel, upstream=upstream):
                self.assert_lock_rejected(
                    self.mutated(
                        self.stable,
                        lambda v: v["source"].update(
                            channel=channel, upstreamVersion=upstream
                        ),
                    ),
                    message,
                )
        # The release version may equal the upstream date or be later.
        for channel, upstream in (
            ("stable", "2026.03.17"),
            ("stable", "2026.03.10"),
            ("nightly", "2026.03.17.000000"),
            ("nightly", "2026.03.16.235959"),
        ):
            with self.subTest(channel=channel, upstream=upstream):
                self.assertEqual(
                    self.lock_errors(
                        self.mutated(
                            self.stable,
                            lambda v: v["source"].update(
                                channel=channel, upstreamVersion=upstream
                            ),
                        )
                    ),
                    [],
                )

    def test_schema_3_lock_binds_the_source_to_the_release_version(self) -> None:
        other = "d" * 64
        cases = (
            (
                lambda v: v["source"].update(
                    archiveUrl=v["source"]["archiveUrl"].replace(
                        f"/{self.stable}/", "/2026.03.16/"
                    )
                ),
                "not bound to version, commit, and digest",
            ),
            (
                lambda v: v["source"].update(archiveSha256=other),
                "not bound to version, commit, and digest",
            ),
            (
                lambda v: v["source"].update(commit="e" * 40),
                "not bound to version, commit, and digest",
            ),
            (lambda v: v["source"].update(commit="E" * 40), "source commit"),
            (lambda v: v["source"].update(archiveSize=0), "archive size"),
            (lambda v: v["source"].update(archiveSize=True), "archive size"),
            (lambda v: v["source"].update(archiveSize=1.5), "archive size"),
            (
                lambda v: v["source"].update(
                    repository="https://github.com/example/yt-dlp.git"
                ),
                "not canonical yt-dlp",
            ),
            (lambda v: v.update(version="2026.3.17"), "YYYY.MM.DD CalVer"),
        )
        for index, (change, message) in enumerate(cases):
            with self.subTest(index=index):
                self.assert_lock_rejected(self.mutated(self.stable, change), message)

    def test_schema_3_lock_binds_recipe_and_overlay(self) -> None:
        legacy_recipe = "fetchii-core-build/v1"
        other = "d" * 64
        cases = (
            (
                self.stable,
                lambda v: v.update(buildRecipe="fetchii-core-build/v3"),
                "not a reviewed recipe",
            ),
            (self.stable, lambda v: v.update(buildRecipe=None), "not a reviewed recipe"),
            (
                self.stable,
                lambda v: v.update(buildRecipe=["fetchii-core-build/v2"]),
                "not a reviewed recipe",
            ),
            (self.stable, lambda v: v.update(overlay=None), "overlay schema"),
            (
                self.stable,
                lambda v: v.update(buildRecipe=legacy_recipe),
                "has no builder overlay",
            ),
            (
                self.stable,
                lambda v: v.update(buildRecipe=legacy_recipe, overlay=None),
                "only valid for a reissued stable release",
            ),
            (
                self.nightly_reissue,
                lambda v: v.update(buildRecipe=legacy_recipe, overlay=None),
                "only valid for a reissued stable release",
            ),
            (self.stable, lambda v: v["overlay"].update(archiveSize=0), "overlay size"),
            (
                self.stable,
                lambda v: v["overlay"].update(archiveSize=True),
                "overlay size",
            ),
            (
                self.stable,
                lambda v: v["overlay"].update(archiveSize=1_048_577),
                "overlay size",
            ),
            (
                self.stable,
                lambda v: v["overlay"].update(
                    archiveUrl=v["overlay"]["archiveUrl"] + ".gz"
                ),
                "named by",
            ),
            (
                self.stable,
                lambda v: v["overlay"].update(archiveSha256=other),
                "named by",
            ),
            (
                self.stable,
                lambda v: v["overlay"].update(
                    archiveUrl=v["overlay"]["archiveUrl"].replace(
                        "downloads.beamdrop.entromoonic.com", "example.com"
                    )
                ),
                "named by",
            ),
            (
                self.stable,
                lambda v: v["overlay"].update(
                    archiveUrl=v["overlay"]["archiveUrl"].replace(
                        "/overlays/", "/sources/"
                    )
                ),
                "named by",
            ),
            (
                self.stable,
                lambda v: v["overlay"].update(
                    archiveUrl=v["overlay"]["archiveUrl"] + "?v=2"
                ),
                "builder overlay",
            ),
            (
                self.stable,
                lambda v: v["overlay"].update(
                    archiveSha256=v["overlay"]["archiveSha256"].upper()
                ),
                "overlay SHA-256",
            ),
        )
        for index, (version, change, message) in enumerate(cases):
            with self.subTest(index=index):
                self.assert_lock_rejected(self.mutated(version, change), message)
        self.assertEqual(
            self.lock_errors(
                self.mutated(
                    self.stable, lambda v: v["overlay"].update(archiveSize=1_048_576)
                )
            ),
            [],
        )

    def test_schema_3_lock_reissue_field_must_name_an_earlier_release(self) -> None:
        cases = (
            (self.stable, "newer release version"),
            ("2026.03.18", "newer release version"),
            ("latest", "YYYY.MM.DD CalVer"),
            ("2026.02.30", "real calendar date"),
            (20260310, "YYYY.MM.DD CalVer"),
            (False, "YYYY.MM.DD CalVer"),
            ("", "YYYY.MM.DD CalVer"),
        )
        for index, (reissue_of, message) in enumerate(cases):
            with self.subTest(index=index):
                self.assert_lock_rejected(
                    self.mutated(self.stable, lambda v: v.update(reissueOf=reissue_of)),
                    message,
                )

    def test_schema_3_lock_requires_the_reviewed_resolver_pip(self) -> None:
        def without_pip(value: dict) -> None:
            value["dependencies"] = [
                item for item in value["dependencies"] if item["name"] != "pip"
            ]

        def with_other_build_dependency(value: dict) -> None:
            without_pip(value)
            value["dependencies"].insert(
                0,
                {
                    "name": "build",
                    "version": "1.2.2",
                    "artifacts": [
                        {
                            "scope": "build",
                            "url": (
                                "https://files.pythonhosted.org/packages/00/00/"
                                "fixture/build-1.2.2-py3-none-any.whl"
                            ),
                            "sha256": "d" * 64,
                        }
                    ],
                },
            )

        def pip_artifact(value: dict) -> dict:
            pip = next(item for item in value["dependencies"] if item["name"] == "pip")
            return pip["artifacts"][0]

        def pip_entry(value: dict) -> dict:
            return next(item for item in value["dependencies"] if item["name"] == "pip")

        cases = (
            (
                lambda v: v["toolchain"].update(pipVersion="25.2"),
                "resolver pip version is not reviewed",
            ),
            (without_pip, "all six required scopes"),
            (with_other_build_dependency, "does not contain resolver pip"),
            (
                lambda v: pip_artifact(v).update(sha256="d" * 64),
                "exact build-scope wheel",
            ),
            (
                lambda v: pip_artifact(v).update(
                    url=(
                        "https://files.pythonhosted.org/packages/00/00/fixture/"
                        "pip-25.1.1-py3-none-any.whl"
                    )
                ),
                "exact build-scope wheel",
            ),
            (lambda v: pip_entry(v).update(version="25.2"), "exact build-scope wheel"),
            (
                lambda v: pip_entry(v)["artifacts"].append(
                    dict(pip_artifact(v), scope="repair")
                ),
                "exact build-scope wheel",
            ),
        )
        for index, (change, message) in enumerate(cases):
            with self.subTest(index=index):
                self.assert_lock_rejected(self.mutated(self.stable, change), message)

    def test_schema_3_lock_keeps_the_dependency_rules_of_schema_2(self) -> None:
        def drop_scope(scope: str):
            def change(value: dict) -> None:
                for dependency in value["dependencies"]:
                    dependency["artifacts"] = [
                        item
                        for item in dependency["artifacts"]
                        if item["scope"] != scope
                    ]
                value["dependencies"] = [
                    item for item in value["dependencies"] if item["artifacts"]
                ]

            return change

        def mutagen(value: dict) -> dict:
            return next(
                item for item in value["dependencies"] if item["name"] == "mutagen"
            )

        cases = (
            (drop_scope("repair"), "all six required scopes"),
            (
                lambda v: mutagen(v).update(
                    artifacts=[
                        item
                        for item in mutagen(v)["artifacts"]
                        if item["scope"] != "runtime"
                    ]
                ),
                "does not contain mutagen",
            ),
            (lambda v: mutagen(v).update(version=">=1.47"), "exact version"),
            (lambda v: mutagen(v).update(name="Mutagen"), "canonical and sorted"),
            (lambda v: v["dependencies"].reverse(), "canonical and sorted"),
            (lambda v: mutagen(v)["artifacts"].reverse(), "artifacts are not canonical"),
            (
                lambda v: mutagen(v)["artifacts"][0].update(
                    url="https://example.com/packages/mutagen-1.47.0-py3-none-any.whl"
                ),
                "canonical PyPI artifact",
            ),
            (lambda v: v.update(dependencies=[]), "dependencies are empty"),
            (lambda v: v["toolchain"].update(pythonVersion="3.12"), "Python version"),
            (
                lambda v: v["toolchain"].update(targetArchitecture="arm64"),
                "universal2",
            ),
        )
        for index, (change, message) in enumerate(cases):
            with self.subTest(index=index):
                self.assert_lock_rejected(self.mutated(self.stable, change), message)

    def test_schema_3_lock_must_be_canonical_json(self) -> None:
        value = self.fixture_lock(self.stable)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "lock.json"
            path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
            errors = check_compliance.validate_lock(path, root=Path(temporary))
            self.assertTrue(any("not canonical" in error for error in errors), errors)
            raw = check_compliance.canonical_json_bytes(value).decode("utf-8")
            path.write_text(
                raw.replace('"reissueOf":null,', '"reissueOf":null,"reissueOf":null,'),
                encoding="utf-8",
            )
            errors = check_compliance.validate_lock(path, root=Path(temporary))
            self.assertTrue(any("duplicate" in error for error in errors), errors)

    # --- reissues ------------------------------------------------------------

    def test_reissue_lock_is_a_pure_function_of_the_earlier_lock(self) -> None:
        for version, base_version in self.reissues.items():
            with self.subTest(version=version):
                base = self.fixture_lock(base_version)
                derived = check_compliance.derive_core_reissue_lock(
                    copy.deepcopy(base), version=version
                )
                self.assertEqual(
                    check_compliance.canonical_json_bytes(derived),
                    (FIXTURE_VERSIONS / "locks" / f"{version}.json").read_bytes(),
                )
                self.assertEqual(derived["reissueOf"], base_version)
                self.assertEqual(derived["toolchain"], base["toolchain"])
                self.assertEqual(derived["dependencies"], base["dependencies"])
                self.assertEqual(
                    derived["source"]["archiveUrl"],
                    base["source"]["archiveUrl"].replace(
                        f"/sources/{base_version}/", f"/sources/{version}/"
                    ),
                )
                for key in ("repository", "commit", "archiveSha256", "archiveSize"):
                    self.assertEqual(derived["source"][key], base["source"][key])
                manifest = self.fixture_manifest(version)
                base_manifest = self.fixture_manifest(base_version)
                for key in ("artifactSha256", "displayVersion"):
                    self.assertEqual(manifest[key], base_manifest[key])
        legacy_reissue = self.fixture_lock(self.legacy_reissue)
        self.assertEqual(legacy_reissue["source"]["channel"], "stable")
        self.assertEqual(legacy_reissue["source"]["upstreamVersion"], self.legacy)
        self.assertEqual(legacy_reissue["buildRecipe"], "fetchii-core-build/v1")
        self.assertIsNone(legacy_reissue["overlay"])
        second = self.fixture_lock(self.second_reissue)
        self.assertEqual(second["buildRecipe"], "fetchii-core-build/v1")
        self.assertEqual(second["source"]["upstreamVersion"], self.legacy)

    def test_reissue_requires_the_recorded_earlier_lock_and_manifest(self) -> None:
        for directory, message in (
            ("locks", f"reissued release {self.stable} has no valid input lock"),
            ("manifests", f"reissued release {self.stable} has no valid release manifest"),
        ):
            with self.subTest(directory=directory):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    versions = self.make_tree(root)
                    (versions / directory / f"{self.stable}.json").unlink()
                    errors = self.record_errors(versions, self.reissue)
                    self.assertTrue(any(message in error for error in errors), errors)
                    self.assertTrue(
                        any(
                            message in error
                            for error in check_compliance.generated_record_errors(
                                root=root
                            )
                        )
                    )

        # The earlier lock must itself be valid, and bound by its own manifest.
        with tempfile.TemporaryDirectory() as temporary:
            versions = self.make_tree(Path(temporary))
            base = self.fixture_lock(self.stable)
            base["toolchain"]["pythonVersion"] = "3.12"
            (versions / "locks" / f"{self.stable}.json").write_bytes(
                check_compliance.canonical_json_bytes(base)
            )
            errors = self.record_errors(versions, self.reissue)
            self.assertTrue(
                any("has no valid input lock" in error for error in errors), errors
            )
        with tempfile.TemporaryDirectory() as temporary:
            versions = self.make_tree(Path(temporary))
            base_manifest = self.fixture_manifest(self.stable)
            base_manifest["inputLockSha256"] = "d" * 64
            (versions / "manifests" / f"{self.stable}.json").write_bytes(
                check_compliance.canonical_json_bytes(base_manifest)
            )
            errors = self.record_errors(versions, self.reissue)
            self.assertTrue(
                any("has no valid release manifest" in error for error in errors),
                errors,
            )

        # A reissue of a release that was never recorded here is rejected.
        with tempfile.TemporaryDirectory() as temporary:
            versions = self.make_tree(Path(temporary))
            manifest = self.fixture_manifest(self.reissue)
            lock = self.mutated(self.reissue, lambda v: v.update(reissueOf="2026.03.01"))
            self.assertEqual(self.lock_errors(lock), [])
            self.write_release(
                versions,
                lock,
                artifact_sha256=manifest["artifactSha256"],
                display_version=manifest["displayVersion"],
            )
            errors = self.record_errors(versions, self.reissue)
            self.assertTrue(
                any(
                    "reissued release 2026.03.01 has no valid input lock" in error
                    for error in errors
                ),
                errors,
            )

    def test_reissue_lock_must_equal_the_derived_lock_exactly(self) -> None:
        other_digest = "d" * 64
        other_overlay = {
            "archiveUrl": (
                "https://downloads.beamdrop.entromoonic.com/fetchii-core/overlays/"
                f"{other_digest}.tar"
            ),
            "archiveSha256": other_digest,
            "archiveSize": 2048,
        }

        def other_commit(value: dict) -> None:
            source = value["source"]
            source["archiveUrl"] = source["archiveUrl"].replace(
                source["commit"], "e" * 40
            )
            source["commit"] = "e" * 40

        def other_source_digest(value: dict) -> None:
            source = value["source"]
            source["archiveUrl"] = source["archiveUrl"].replace(
                source["archiveSha256"], other_digest
            )
            source["archiveSha256"] = other_digest

        cases = (
            (self.reissue, lambda v: v["dependencies"][0].update(version="2026.1.2")),
            (self.reissue, lambda v: v["dependencies"].pop(1)),
            (self.reissue, lambda v: v["toolchain"].update(pythonVersion="3.12.11")),
            (self.reissue, lambda v: v.update(overlay=other_overlay)),
            (self.reissue, lambda v: v["source"].update(archiveSize=3000009)),
            (self.reissue, lambda v: v["source"].update(upstreamVersion="2026.03.16")),
            (
                self.reissue,
                lambda v: v["source"].update(
                    channel="nightly", upstreamVersion="2026.03.17.000000"
                ),
            ),
            (self.reissue, other_commit),
            (self.reissue, other_source_digest),
            # Names another recorded release than the one it was derived from.
            (self.reissue, lambda v: v.update(reissueOf=self.nightly)),
            (self.reissue, lambda v: v.update(reissueOf=self.legacy)),
            # A rebuild with the current recipe is not a reissue of an earlier-format release.
            (
                self.legacy_reissue,
                lambda v: v.update(
                    buildRecipe="fetchii-core-build/v2", overlay=other_overlay
                ),
            ),
            (
                self.nightly_reissue,
                lambda v: v["source"].update(upstreamVersion="2026.03.19.233012"),
            ),
        )
        for index, (version, change) in enumerate(cases):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                versions = self.make_tree(root)
                manifest = self.fixture_manifest(version)
                lock = self.mutated(version, change)
                self.assertEqual(self.lock_errors(lock), [])
                self.write_release(
                    versions,
                    lock,
                    artifact_sha256=manifest["artifactSha256"],
                    display_version=manifest["displayVersion"],
                )
                errors = self.record_errors(versions, version)
                self.assertTrue(
                    any("is not exactly derived from" in error for error in errors),
                    errors,
                )
                self.assertTrue(check_compliance.generated_record_errors(root=root))

    def test_reissue_must_republish_the_identical_artifact_claims(self) -> None:
        for version in self.reissues:
            manifest = self.fixture_manifest(version)
            for claims, message in (
                (
                    {"artifact_sha256": "d" * 64},
                    "reissue artifact SHA-256 differs from",
                ),
                (
                    {"display_version": "deadbeef"},
                    "reissue display version differs from",
                ),
            ):
                with self.subTest(version=version, claims=sorted(claims)):
                    with tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        versions = self.make_tree(root)
                        record = self.write_release(
                            versions,
                            self.fixture_lock(version),
                            **(
                                {
                                    "artifact_sha256": manifest["artifactSha256"],
                                    "display_version": manifest["displayVersion"],
                                }
                                | claims
                            ),
                        )
                        errors = self.record_errors(versions, version)
                        self.assertTrue(
                            any(message in error for error in errors), errors
                        )
                        self.assertTrue(
                            any(
                                message in error
                                for error in check_compliance.generated_record_errors(
                                    root=root
                                )
                            )
                        )
                        # Independently supplied claims are held to the same rule.
                        supplied = {
                            "artifact_url": manifest["artifactUrl"],
                            "artifact_sha256": manifest["artifactSha256"],
                            "display_version": manifest["displayVersion"],
                        } | claims
                        errors = check_compliance.validate_core_record(
                            record, root=root, **supplied
                        )
                        self.assertTrue(
                            any(message in error for error in errors), errors
                        )

    def test_supplied_claims_validate_a_v4_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            versions = self.make_tree(root)
            for version in self.all_versions:
                manifest = self.fixture_manifest(version)
                with self.subTest(version=version):
                    self.assertEqual(
                        check_compliance.validate_core_record(
                            versions / f"{version}.md",
                            artifact_url=manifest["artifactUrl"],
                            artifact_sha256=manifest["artifactSha256"],
                            display_version=manifest["displayVersion"],
                            root=root,
                        ),
                        [],
                    )

    # --- the v4 record is matched in full -----------------------------------

    def test_v4_record_oracle_rejects_a_change_to_any_line(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            versions = self.make_tree(Path(temporary))
            for version in (self.nightly, self.legacy_reissue):
                record = versions / f"{version}.md"
                canonical = record.read_bytes()
                lines = canonical.decode("utf-8").split("\n")
                self.assertEqual(lines[-1], "")
                for index in range(len(lines) - 1):
                    for label, mutation in (
                        ("changed", lines[:index] + [lines[index] + "x"] + lines[index + 1 :]),
                        ("removed", lines[:index] + lines[index + 1 :]),
                        ("repeated", lines[: index + 1] + lines[index:]),
                    ):
                        with self.subTest(version=version, line=index, kind=label):
                            record.write_bytes("\n".join(mutation).encode("utf-8"))
                            self.assertTrue(self.record_errors(versions, version))
                for label, mutation in (
                    ("truncated", canonical[:-1]),
                    ("extra newline", canonical + b"\n"),
                    ("byte order mark", b"\xef\xbb\xbf" + canonical),
                    ("carriage returns", canonical.replace(b"\n", b"\r\n")),
                ):
                    with self.subTest(version=version, kind=label):
                        record.write_bytes(mutation)
                        self.assertTrue(self.record_errors(versions, version))
                record.write_bytes(canonical)
                self.assertEqual(self.record_errors(versions, version), [])

    def test_v4_record_rejects_unlocked_identity_claims(self) -> None:
        lock = self.fixture_lock(self.nightly)
        mutations = (
            ("`2026.03.19.233011` (`nightly`)", "`2026.03.19.233011` (`stable`)"),
            ("yt-dlp-nightly-builds/releases/tag", "yt-dlp/releases/tag"),
            ("- **Reissue of:** none", "- **Reissue of:** [`2026.03.17`](2026.03.17.md)"),
            (lock["overlay"]["archiveSha256"], "d" * 64),
            ("`10240` bytes", "`10241` bytes"),
            ("fetchii-core-build/v2", "fetchii-core-build/v1"),
            (" --runtime-hook=fetchii-overlay/fetchii_core_hooks.py", ""),
            (f"--commit {lock['source']['commit']}", f"--commit {'e' * 40}"),
            ("the builder overlay and every", "every"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            versions = self.make_tree(Path(temporary))
            record = versions / f"{self.nightly}.md"
            canonical = record.read_text(encoding="utf-8")
            for before, after in mutations:
                with self.subTest(before=before[:40]):
                    self.assertIn(before, canonical)
                    record.write_text(
                        canonical.replace(before, after, 1), encoding="utf-8"
                    )
                    errors = self.record_errors(versions, self.nightly)
                    self.assertTrue(
                        any("canonical lock-bound oracle" in error for error in errors),
                        errors,
                    )

    def test_v4_record_needs_its_lock_and_manifest_sidecars(self) -> None:
        for directory, message in (
            ("locks", "input lock is invalid"),
            ("manifests", "release manifest is invalid"),
        ):
            with self.subTest(directory=directory):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    versions = self.make_tree(root)
                    (versions / directory / f"{self.nightly}.json").unlink()
                    errors = check_compliance.generated_record_errors(root=root)
                    self.assertTrue(any(message in error for error in errors), errors)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            versions = self.make_tree(root)
            (versions / f"{self.nightly}.md").unlink()
            errors = check_compliance.generated_record_errors(root=root)
            self.assertTrue(
                any("input lock has no fixed-path record" in error for error in errors)
            )
            self.assertTrue(
                any("release manifest has no fixed-path record" in e for e in errors)
            )

    def test_a_record_that_only_names_the_v4_schema_is_not_a_locked_record(
        self,
    ) -> None:
        contents = (
            "<!-- generated by release_records.py; deterministic; do not edit -->\n"
            "# fetchii-core 2026.05.01 — corresponding-source record\n"
            "\n"
            "- **Schema:** `fetchii-core-record/v4`\n"
        )
        self.assertEqual(
            check_compliance.record_status("fetchii-core", contents),
            "legacy/manual record",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            versions = self.make_tree(root)
            (versions / "2026.05.01.md").write_text(contents, encoding="utf-8")
            errors = check_compliance.generated_record_errors(root=root)
            self.assertTrue(
                any("must use the locked v3 or v4 schema" in error for error in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
