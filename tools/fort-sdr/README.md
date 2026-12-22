# FIP-106 offline reference experiment

Run `cargo test --manifest-path tools/fort-sdr/Cargo.toml --release --locked -- --nocapture` on a Unix system. The standalone workspace keeps vanilla SDR dependencies out of the testnet and the wallet. It does not load a trusted setup or run a pairing verifier. All results are local evidence only.

## Boundaries

The 32 GiB entry points fix a 30-level binary source tree and ten levels of arity eight for the column and final replica roots. They use the V1_1_0 stacked graph, six base and eight expansion parents, eleven layers and the 37-entry repeated parent list. Data leaves must already be packed as Fr32. The source reader must end exactly after 32 GiB. Reserved capacity requires all zeros. Identity, ticket and draw order use the FIP-106 v2 transcript. The profile digest covers the exact observation.json file including the final newline. The fixture does not set any consensus activation parameters.

The verifier obtains the context, authenticated roots, beacons, heights and delay from the caller. It directly checks all requested source, parent, column, label and replica openings. Openings disclose data, so use synthetic or authorised public data only. The Winterfell proof checks modular addition carries for each opened encoding with eight little-endian u32 limbs, canonical host checks and zero carry at each sample boundary. The proof also binds the opening transcript. Never verify or accept the subproof by itself. This split verifier does not implement the entire FIP-106 relation inside the AIR. It cannot admit capacity, prove a physical storage claim, change rewards, or authorise pruning.

## Reproduction

The test uses 512 nodes with all eleven layers, for a 16 KiB sector. It runs both stages, decodes every byte, closes the files and checks the replacement again. The full-width verifier must reject this small fixture. Full 32 GiB graph parent checks run independently, including the highest index. For comparison against the [reference pin](https://github.com/filecoin-project/rust-fil-proofs/tree/4412ffd917d59c017c08aecf42801ee45588539d), copy the experiment to a scratch directory, point the three Filecoin dependencies in that copy to the corresponding local crates from the exact pin and repeat the tests with a separate lockfile. Compare the three roots and the printed graph positions. Crate releases and the reference revision differ in source.

The full-size `Replica::seal` helper is deliberately a simple disk implementation. Use a new private directory on a dedicated volume with space for 352 GiB of labels, up to 64 GiB for the data tree, two approximately 36.6 GiB octary trees, the original input and filesystem overhead. It performs random access to previous labels and can take substantial time. No test launches it automatically. A partial directory is never reused. Keep the opening store private, and use a separate trusted copy of the statement when verifying.

Before calling `Replica::audit_replacement`, independently validate the signed assignment, provider, network, placement, lineage, original manifest, packed data root and both finalised rounds. Convert deadlines to the authenticated block-height schedule externally. Full readback recomputes both the data root and the octary replica root from the bytes read, with memory proportional to tree depth. The helper checks the exact expected context, a distinct replacement provider, a nonempty predecessor, and both proofs before full readback. A provider's file receipt is insufficient. Independent providers, timed end-to-end transfer and finalised seal acceptance remain separate requirements.

## Signed possession check

The second fixture uses a fresh test-only provider and 4,096 nodes (128 KiB). It verifies both stages and then reads 32 distinct regions from that very replica. It authenticates the ML-DSA-65 response and reconstructs the stored octary root from each range. At this geometry every region is selected. The test rejects the reduced response at full width, a different epoch, an altered signed body and a new signature over corrupted disk contents. This is a deterministic coverage test for the readback path. It gives no estimate of fault rates or full-size performance.

Keep the path to the repository's `fort-crypto` crate valid when copying this experiment for comparison. Supply the independently frozen statement and window to `Window::verify`. The caller checks the assignment, eligibility, schedule, finality, opportunity count and duplicate obligations. The helper has no live network or settlement interface.

## Opt-in synthetic end-to-end trial

Use a private volume with over 600 GiB free. This can take many days.
Run `cargo run --locked --release -- --synthetic-32gib /path/to/new-directory`
from this standalone workspace. The directory must not exist. The run
uses synthetic Chain 4099 inputs, an ephemeral signer and fixture beacons.
It writes the public statement inputs, both proofs, signed response and
disk trees. Keep these files private. A partial run supplies no evidence
of a complete seal. There is no automatic deletion or overwrite.

The reduced 1 MiB regression covers 256 regions. It closes and reopens
the same store after each proof stage and verifies the subsequent signed
response. A complete scan detects modified data outside the 32 requested
regions. The scan uses bounded positional buffers without moving any
shared file cursor. Supply independently verified acceptance and draw
heights to `Replica::audit_retention`. An epoch number is insufficient.
No fixture tests real provider independence or grants pruning permission.

## Transferring a recovered test share

Version 2 of this isolated experiment fixes a prover failure on zero-carry
openings. Two deterministic public padding terms after the final asserted
zero carry encode a known carry and its return to zero. Both sides derive
the same terms. All four live samples, boundary checks and Winterfell options
remain in force. The changed experiment profile separates these artifacts
from earlier trials. Keep unfinished version 1 data separate.

Run the acceptance test with a fresh output path in
`FORT_A12_PACKED_FIXTURE`. Transfer the resulting public synthetic prefix
to a separate host and retain the printed `full_comm_d` independently.
Invoke `fort-sdr --repair-fixture NEW_DIR PREFIX FULL_COMM_D`. The trial
checks the full padded root from the prefix and assumed zero suffix before
creating a reduced store. Compare `NEW_DIR/recovered.fr32` byte for byte
on return. Never supply personal records or a live key. This synthetic
test does not validate an external provider or activate a proof profile.

The same arguments also work with `--repair-8mib` for a padded smoke
test and `--repair-32gib` for the full-width experiment. Supply an empty
destination name that does not yet exist. Allow over 490 GiB of working
space for a full run and monitor free space throughout. The tool streams
the zero suffix, bounds the current layer's write buffer to 1 MiB, verifies
the sector after reopening, then decodes the prefix and checks all remaining
bytes are zero. Only compare the returned prefix after successful exit.
Storage eligibility and pruning remain disabled.
