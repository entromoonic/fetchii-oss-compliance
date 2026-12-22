<!-- Documentation template only. Production bytes are rendered by release_records.py. -->
# fetchii-core YYYY.MM.DD — corresponding-source record

Two format pairs are accepted. The input lock's `schemaVersion` selects the record
schema: a schema 3 lock renders `fetchii-core-record/v4`, and a schema 2 lock (the
earlier format) renders `fetchii-core-record/v3`. The pairs cannot be mixed.

## Current format: `fetchii-core-record/v4` (schema 3 lock)

- **Schema:** `fetchii-core-record/v4`
- **Release version:** Fetchii's own exact `YYYY.MM.DD` version
- **Upstream version:** the upstream yt-dlp version and its channel: `stable`
  (`YYYY.MM.DD`) or `nightly` (`YYYY.MM.DD.HHMMSS`). The release version never
  predates the upstream date
- **Reissue of:** `none`, or the earlier release version whose identical signed
  artifact this release republishes
- **Display version:** eight lowercase hex characters
- **Artifact:** exact
  `https://downloads.beamdrop.entromoonic.com/fetchii-core/fetchii-core_macos_{version}.tar.gz`
  URL plus exact SHA-256
- **Input lock:** relative link plus the exact lock SHA-256
- **Release manifest:** canonical `manifests/{version}.json` sidecar containing the
  independent display version, artifact URL/SHA-256, and input-lock SHA-256
- **Upstream release:** the release page of that upstream version, in
  `yt-dlp/yt-dlp` for `stable` and `yt-dlp/yt-dlp-nightly-builds` for `nightly`
- **yt-dlp commit:** the full 40-character commit
- **Locked source object:** immutable version/commit/digest URL, SHA-256, and byte length
- **Builder overlay:** `none`, or the immutable digest-named `.tar` URL, SHA-256, and
  byte length of the source files the build adds to the yt-dlp tree
- **Toolchain:** exact CPython patch and pip versions targeting macOS universal2
- **License:** the bundle includes `mutagen` under GPLv2-or-later; see
  [`../GPLv2.txt`](../GPLv2.txt).
- **Build recipe:** the lock's recipe name followed by its numbered steps

The two reviewed build recipes expand to these steps:

- `fetchii-core-build/v2`: unpack the locked source object and the builder overlay
  inside its `yt-dlp/` directory; for a `nightly` upstream only, run
  `python3 fetchii-overlay/stamp_core_version.py` with the upstream version, channel,
  origin and commit; run `python3 devscripts/make_lazy_extractors.py`; then
  `python3 -m bundle.pyinstaller --onedir --target-architecture universal2
  --runtime-hook=fetchii-overlay/fetchii_core_hooks.py`.
- `fetchii-core-build/v1`: `python3 devscripts/make_lazy_extractors.py`, then
  `python3 -m bundle.pyinstaller --onedir --target-architecture universal2`, with no
  overlay. It appears only in reissues that trace back to a schema 2 release.

Reproduction accepts only the locked source object, the builder overlay, and the
dependency artifacts. It must not clone a tag, resolve `latest`, parse an installed
environment, or redownload an input to discover its digest.

The canonical schema 3 lock is stored at `locks/{version}.json` and has these required
fields. `reissueOf` and `overlay` are always present and may be `null`:

```json
{
  "schemaVersion": 3,
  "component": "fetchii-core",
  "version": "YYYY.MM.DD",
  "reissueOf": null,
  "source": {
    "repository": "https://github.com/yt-dlp/yt-dlp.git",
    "channel": "stable",
    "upstreamVersion": "YYYY.MM.DD",
    "commit": "<40 lowercase hex>",
    "archiveUrl": "https://downloads.beamdrop.entromoonic.com/fetchii-core/sources/YYYY.MM.DD/<commit>/<sha256>.tar.gz",
    "archiveSha256": "<64 lowercase hex>",
    "archiveSize": 123456
  },
  "overlay": {
    "archiveUrl": "https://downloads.beamdrop.entromoonic.com/fetchii-core/overlays/<sha256>.tar",
    "archiveSha256": "<64 lowercase hex>",
    "archiveSize": 10240
  },
  "buildRecipe": "fetchii-core-build/v2",
  "toolchain": {
    "pythonImplementation": "CPython",
    "pythonVersion": "<exact X.Y.Z>",
    "pipVersion": "<the reviewed resolver pip version>",
    "targetPlatform": "macos",
    "targetArchitecture": "universal2"
  },
  "dependencies": [
    {
      "name": "mutagen",
      "version": "<exact version>",
      "artifacts": [
        {"scope": "runtime", "url": "https://files.pythonhosted.org/packages/<immutable artifact>", "sha256": "<64 lowercase hex>"}
      ]
    }
  ]
}
```

Schema 3 rules, in addition to the dependency rules below:

- The source archive URL is keyed by the **release** version, the commit, and the
  archive SHA-256. The overlay URL is keyed only by the overlay SHA-256, and the
  overlay is at most 1 MiB.
- `fetchii-core-build/v2` requires an overlay. `fetchii-core-build/v1` requires
  `"overlay": null`, a `stable` channel, and a non-null `reissueOf`.
- The dependencies must include the one reviewed resolver `pip` as its exact
  `build`-scope wheel, and `toolchain.pipVersion` must be that version.
- `reissueOf`, when set, names an earlier release version. That release's lock and
  manifest must already be recorded here. The reissue lock must equal, byte for byte,
  the lock derived from the earlier lock and the new release version: the same
  repository, commit, archive SHA-256 and size, toolchain and dependencies, with the
  source URL re-keyed to the new release version. A schema 3 base also passes on its
  channel, upstream version, overlay and recipe unchanged; a schema 2 base becomes
  channel `stable`, upstream version equal to its tag, no overlay, and recipe
  `fetchii-core-build/v1`. The reissue manifest must repeat the earlier release's
  `artifactSha256` and `displayVersion`.

## Earlier format: `fetchii-core-record/v3` (schema 2 lock)

- **Schema:** `fetchii-core-record/v3`
- **Artifact:** exact
  `https://downloads.beamdrop.entromoonic.com/fetchii-core/fetchii-core_macos_{version}.tar.gz`
  URL plus exact SHA-256
- **Input lock:** relative link plus the exact lock SHA-256
- **Release manifest:** canonical `manifests/{version}.json` sidecar containing the
  independent display version, artifact URL/SHA-256, and input-lock SHA-256
- **yt-dlp tag and commit:** exact CalVer tag, equal to the release version, plus the
  full 40-character commit
- **Locked source object:** immutable version/commit/digest URL, SHA-256, and byte length
- **Toolchain:** exact CPython patch and pip versions targeting macOS universal2
- **License:** the bundle includes `mutagen` under GPLv2-or-later; see
  [`../GPLv2.txt`](../GPLv2.txt).
- **Build recipe:** `python3 -m bundle.pyinstaller --onedir --target-architecture universal2`

The schema 2 lock has no `reissueOf`, `overlay`, or `buildRecipe` field, and its
`source` carries `tag` in place of `channel` and `upstreamVersion`:

```json
{
  "schemaVersion": 2,
  "component": "fetchii-core",
  "version": "YYYY.MM.DD",
  "source": {
    "repository": "https://github.com/yt-dlp/yt-dlp.git",
    "tag": "YYYY.MM.DD",
    "commit": "<40 lowercase hex>",
    "archiveUrl": "https://downloads.beamdrop.entromoonic.com/fetchii-core/sources/YYYY.MM.DD/<commit>/<sha256>.tar.gz",
    "archiveSha256": "<64 lowercase hex>",
    "archiveSize": 123456
  },
  "toolchain": {"...": "as in schema 3"},
  "dependencies": ["... as in schema 3 ..."]
}
```

## Locked dependencies

Both formats share this section. The generated record contains a stable table of every
dependency's canonical name, exact canonical PEP 440 version, immutable PyPI URL,
SHA-256, and resolution scope. The six required scopes are `runtime`, `build`,
`pyinstaller`, `repair`, `curl-arm64`, and `curl-x86-64`.

## Release manifest

Both formats use the same canonical release manifest, with exactly these fields:

```json
{
  "artifactSha256": "<64 lowercase hex>",
  "artifactUrl": "https://downloads.beamdrop.entromoonic.com/fetchii-core/fetchii-core_macos_YYYY.MM.DD.tar.gz",
  "component": "fetchii-core",
  "displayVersion": "<8 lowercase hex>",
  "inputLockSha256": "<64 lowercase hex>",
  "schemaVersion": 1,
  "version": "YYYY.MM.DD"
}
```

Missing mutagen, any missing scope, a floating or non-canonical version, a mutable URL,
missing source identity/size, non-canonical bytes, or a lock/record/artifact digest
mismatch is release-blocking. Production records use the fixed path `{version}.md`; a
same-version byte conflict must never be hidden behind a digest-suffixed filename.
Production record bytes are matched in full against an independent lock-bound renderer;
its display/artifact expectations come only from the fixed-path canonical release
manifest. Extra, duplicate, conflicting, or nested record fields are not accepted.
