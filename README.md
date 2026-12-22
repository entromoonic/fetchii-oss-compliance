# Fetchii — Open-Source Compliance & Corresponding Source

Fetchii, by **Entromoonic, Ltd.**, is a closed-source application, but it
redistributes a few components licensed under the GNU **GPL / LGPL**. This repository
exists to preserve the corresponding-source and build-input records associated with
redistributed binaries. Generated core records (v3 and v4) bind an exact binary digest
to a locked source object, source revision, exact toolchain, and deterministic dependency
lock. Older recipe-only entries are retained and explicitly labelled as legacy; their
presence is not presented as proof that a missing historical digest was captured.
Generated aria2 v4 records separately bind a Builder release version and an upstream
aria2 version, plus the canonical upstream origin URL, the carried release source
archive used for reproduction, and the signed artifact URL.

This repository is the public evidence and source-discovery location referenced from the
app's **About → Acknowledgments** screen. Whether a particular distribution satisfies
all applicable license obligations depends on that distribution and its complete record;
the repository index alone does not establish that conclusion.

## Components we redistribute under GPL / LGPL

| Component | License | Where it ships | Upstream | Records |
|-----------|---------|----------------|----------|---------|
| **aria2** (`aria2c`) | GPLv2 | bundled in the app `.app`/DMG | <https://github.com/aria2/aria2> | [`aria2/versions/`](aria2/versions/) |
| **FFmpeg** (`ffmpeg`, `ffprobe`) | LGPLv2.1 | bundled in the app `.app`/DMG | <https://github.com/FFmpeg/FFmpeg> | [`ffmpeg/versions/`](ffmpeg/versions/) |
| **mutagen** | GPLv2-or-later | bundled inside the runtime-downloaded `fetchii-core` engine | <https://github.com/quodlibet/mutagen> | [`fetchii-core/versions/`](fetchii-core/versions/) |

Notes:

- aria2 and FFmpeg are invoked as **separate executables**; they are not linked into
  the application (mere aggregation under the GPL/LGPL).
- `fetchii-core` is a [PyInstaller](https://pyinstaller.org/) bundle of
  [**yt-dlp**](https://github.com/yt-dlp/yt-dlp) (Unlicense — no source obligation). Its
  default dependency set bundles **mutagen** (GPLv2-or-later), which is why it is listed
  here. The other bundled dependencies (pycryptodomex, brotli, certifi, requests,
  urllib3, websockets) are under permissive licenses.
- FFmpeg is built **without** `--enable-gpl` or `--enable-nonfree` (no x264/x265). It
  statically links the permissive (BSD/MIT) libraries libvpx, libopus, libvorbis and
  libdav1d, and uses Apple VideoToolbox for hardware encoding. FFmpeg builds whose
  records list `--enable-libmp3lame` also statically link the
  [LAME](https://lame.sourceforge.io/) MP3 encoder library (`libmp3lame`,
  LGPLv2-or-later, used here under LGPLv2.1); its exact source archive is part of that
  record's corresponding source. Earlier FFmpeg records do not include LAME.

## How to find the source for *your* version

The corresponding source must match the **exact binary received**. Generated records are
kept under each component's `versions/` directory and include the binary SHA-256. A
generated record points only to the source archive captured during the build and to its
recorded SHA-256 and byte length; it never asks a reviewer to rediscover provenance by
resolving an upstream tag or `latest` URL again. fetchii-core records additionally
carry the exact yt-dlp commit and a canonical input lock containing exact CPython
and pip versions for a macOS/universal2 toolchain, every dependency resolved across all
six build scopes, immutable PyPI artifact URLs, and source hashes. An independent
canonical release manifest supplies the expected display version, artifact URL and
artifact SHA-256; record policy never accepts those claims merely because the record
asserts them itself.

fetchii-core records exist in exactly two format pairs. The lock schema selects the
record schema, and the two cannot be mixed:

- **Schema 2 lock → `fetchii-core-record/v3`** (the earlier format). The release
  version is the upstream yt-dlp tag and the build is one fixed PyInstaller command.
  Records in this format stay valid and are never rewritten.
- **Schema 3 lock → `fetchii-core-record/v4`.** The release version is Fetchii's own
  and is recorded separately from the upstream identity: the upstream channel
  (`stable` or `nightly`), the upstream version, and the commit. A release version
  never predates its upstream version. The lock names a reviewed build recipe, and the
  record lists that recipe's steps. For the current recipe the lock also names a
  *builder overlay*: a small source archive, stored under its own SHA-256, holding the
  files the build adds to the yt-dlp tree. The overlay is part of the corresponding
  source, and the record links it next to the locked source object.

A v4 record may be a **reissue** (`Reissue of`): the identical signed artifact of an
earlier recorded release, republished under a newer release version without a rebuild.
Policy accepts a reissue only when the earlier release's lock and manifest are recorded
here, the new lock is exactly the lock derived from the earlier lock and the new release
version (the same source commit and archive bytes, toolchain, and dependencies), and the
manifest repeats the earlier release's artifact SHA-256 and display version.

Immutable release paths are version-keyed rather than digest-suffixed:
`aria2/versions/{releaseVersion}.md`, `fetchii-core/versions/{version}.md`, and
`fetchii-core/versions/locks/{version}.json`. Each core record also requires the fixed
sidecar `fetchii-core/versions/manifests/{version}.json`, whose canonical bytes bind to
the corresponding input-lock digest. Each aria2 v4 record likewise requires canonical
`aria2/versions/evidence/{releaseVersion}.json`, which binds its exact record hash and the
separate release/upstream identities and source/archive/artifact roles. The fixed path
and Builder release URLs use `releaseVersion`; the upstream URL and source revision use
`upstreamVersion`. Reusing a release version with different bytes is a
conflict, not a new filename. Core records accept only the matching artifact URL
`https://downloads.beamdrop.entromoonic.com/fetchii-core/fetchii-core_macos_{version}.tar.gz`;
`latest`, a foreign host, or another path is invalid. Version records are top-level
files; nested record directories other than the fixed core `locks/` and `manifests/`
sidecars and aria2 `evidence/` sidecar are rejected and never indexed.

Pull-request policy compares every existing record, core lock, core release-manifest,
and aria2 evidence byte against the exact base commit. Existing protected paths cannot
be edited, replaced, or deleted; a release is represented only by adding new
fixed-version paths. The check fails closed when the base commit or its history is
unavailable locally.

New aria2 records must use the deterministic v4 format. Its two version identities and
three URL roles are fixed and non-interchangeable: the upstream URL is provenance only,
reproduction uses the
carried source archive published with the release, and the signed artifact has its own
release asset URL. The repository policy rejects role substitution, malformed or
uppercase digests, missing/orphan evidence, older schemas, and extra record bytes.

The deterministic [`fetchii-releases.md`](fetchii-releases.md) page is a convenience
index of component records. It is generated from the repository tree and checked in CI;
the per-component records remain the primary path. The index does not claim to map app
release numbers and does not turn a legacy recipe into a locked record. The pinned index
generator predates the v4 core format and lists v4 core records as
`legacy/manual record`; the policy check, not the index label, establishes that a
record is locked.

The required Builder protocol is record-first: source/lock inputs are staged first, the
OSS record and its canonical sidecar evidence are preserved with a fast-forward-safe
retry, and only then may a GitHub Release, core binary object, or client `version.json`
become visible. This repository documents and validates the record format; Builder
workflow policy must separately verify that a production path enforces the ordering.

License texts live next to each component (`aria2/GPLv2.txt`, `ffmpeg/LGPLv2.1.txt`,
`fetchii-core/GPLv2.txt`).

## Source-availability contact

For questions or requests concerning the corresponding source associated with a
particular Fetchii distribution, contact **contact@entromoonic.com**. This discovery
page does not state a legal conclusion about a particular distribution or replace the
terms accompanying it.

## What is intentionally not here

This repository contains only the corresponding source the licenses require — the
upstream source and the component build recipes. Fetchii's proprietary build pipeline
(CI orchestration, code-signing, notarization, CDN distribution) is not part of any
GPL/LGPL component's corresponding source and is not included.
