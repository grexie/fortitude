# Preserved `v0.4.5` Baseline Cross-Language Evidence (`A11`)

These files are copied verbatim from `Fortitude-v0.4.5-evidence.zip` (SHA-256 `001db330dab1dd1c6acf987f4204781f9fffec89ff81909c82270a84937844e5`):

- `cross.rs` — reproduced the `v0.4.5` `A11` finding where a fourth unseeded peer replayed blocks 1–5 and rejected block 6 because the registry write had been seeded directly into leader/replica state outside an empty block 6.
- `cross.mjs` — TypeScript cross-language verification script checking the emitted archive range and committee handover vectors.

The corrected replayable on-chain `ArchiveRegistry.for` regression lives in `tests/acceptance/src/v046_r6_tests.rs` (`r6_a11_replayable_onchain_archive_registration_gzip_and_clean_joiner`) and `libfortitude/test/libfortitude.test.ts`.
