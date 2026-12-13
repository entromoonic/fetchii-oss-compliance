# fetchii-core lock schema 3 and record v4 — 2026-12-13

- New fetchii-core locks are schema 3 and render `fetchii-core-record/v4`. They record the release version separately from the upstream yt-dlp identity (`stable` or `nightly` channel, upstream version, commit), name a reviewed build recipe and a digest-named builder overlay source archive, and may mark a release as a reissue of an earlier one.
- `check_compliance.py` accepts exactly two format pairs, selected by the lock schema: schema 2 lock → v3 record (unchanged) and schema 3 lock → v4 record. Both are matched byte for byte against the lock-bound renderer. The pairs cannot be mixed.
- A reissue is accepted only when the earlier release's lock and manifest are already recorded, the new lock is exactly the lock derived from the earlier lock and the new release version, and the manifest repeats the earlier artifact SHA-256 and display version.
- No historical record, lock or manifest changes, and the pinned index generator is unchanged; it lists v4 core records as `legacy/manual record`.
- This policy change must merge before Builder publishes the first schema 3 core release, otherwise the record-first compliance PR fails its required check.

# FFmpeg LAME (MP3) build profile — 2026-11-04

- Builder adds LGPL libmp3lame (LAME 4.0) to the FFmpeg build so the app can encode MP3. New Builder locks carry a seventh source, `lame-source.tar.gz`, and the configure flag `--enable-libmp3lame` right after `--enable-libdav1d`.
- `ffmpeg_records.py` now accepts exactly two build profiles: the historical six-source profile (8.0.1 and the legacy 8.0 recipe stay valid unchanged) and the MP3 profile with LAME as the last source. Flags and source sets cannot be mixed. Records render the flags from the validated lock.
- No historical record, lock, evidence or the pinned index generator changes. This policy PR must merge before Builder runs an FFmpeg `publish=true` build with LAME, otherwise the record-first compliance PR fails its required check.

# FFmpeg corresponding-source policy support

- Core 2026.08.19 and aria2 Builder 1.37.1 records were published through checked squash PRs.
- FFmpeg Builder 8.0.1 completed source capture, universal builds, signing and Apple notarization. Its publication candidate preserves the original signed bytes and source closure.
- The required OSS policy check rejected the producer's evidence and lock directories because the checker had no FFmpeg v1 bundle support.
- Add only the defined FFmpeg directories, strict paired record/lock/evidence validation, and append-only protection for both JSON sidecars. Preserve the exact historical 8.0 record; reject new legacy-format replacements and orphan or unsafe sidecar paths.
- Keep the pinned index generator unchanged. No branch protection or required check is bypassed.
- Completed strict bundle validation and 19 targeted regression tests. All 69 repository tests, the policy check against the actual signed candidate, append-only checks against ec77822fd2690e60a530663b45dc53ae1c4daade, and git diff --check pass.
- Publish this policy change separately from the unmerged candidate. Its publication job timed out while the required check failed; rerun the existing FFmpeg workflow with the same inputs after the policy PR merges, preserving each run's source and signing evidence identity.
- No FFmpeg 8.0.1 version record has been merged and no GitHub binary release has been published yet.
- Corrected the rejected legacy-record diagnostic to name FFmpeg v1. The policy-only PR passed its required offline-policy check; the diagnostic change preserves validation behavior.
