"""Prepare a temporary, revision-pinned Binius64 source tree for wide indices.

Usage: python3 wide.py CLEAN_BINIUS64_CLONE NEW_DIRECTORY
Only the sparse indices become u128. No field, protocol or hash changes.
No writes to the clone, Cargo cache, or Fortitude sources.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

REV = "487127b4af96f5d0c0bf2c960fcd0c706ef13b11"
src, dst = (Path(a).resolve() for a in sys.argv[1:])
dst.mkdir(mode=0o700)
archive = subprocess.check_output(["git", "-C", src, "archive", "--format=tar", REV])
subprocess.run(["tar", "-xf", "-", "-C", dst], input=archive, check=True)


def update(name, digest, edits):
    p = dst / "crates" / name
    old = p.read_bytes()
    if hashlib.sha256(old).hexdigest() != digest:
        raise ValueError("unexpected source " + name)
    text = old.decode()
    for a,b in edits:
        if a not in text:
            raise ValueError("unexpected source pattern " + a)
        text = text.replace(a,b)
    p.write_text(text)


update("math/src/multilinear/sparse.rs",
       "7086e93c318676c459e8102f017455fa61c13ae9c0f45f5c4c28c337081d306c", [
    ("Vec<u64>", "Vec<u128>"), ("[u64]", "[u128]"), ("index: u64", "index: u128"),
    ("u64::BITS", "u128::BITS"), ("less than 64", "less than 128"),
    ("1u64 << log_len", "1u128 << log_len"), ("`u64`.", "`u128`."),
    ("let log_len = 40;", "let log_len = 65;"),
    ("#[test]\n\tfn boolean_point_reads_the_bit()", """#[test]
    fn distinct_high_address_bit() {
        let hi = 1u128 << 64;
        let v = SparseBitVector::new(65, vec![3, 3 | hi, 3]);
        assert_eq!(v.indices(), &[3 | hi]);
        let mut point = vec![B128::ZERO; 65];
        point[0] = B128::ONE;
        point[1] = B128::ONE;
        assert_eq!(evaluate_sparse_b1_multilinear_native(&v, &point), B128::ZERO);
        point[64] = B128::ONE;
        assert_eq!(evaluate_sparse_b1_multilinear_native(&v, &point), B128::ONE);
        assert_eq!(evaluate_sparse_b1_multilinear(&v, &point), B128::ONE);
    }

    #[test]
    fn boolean_point_reads_the_bit()""")])
update("verifier/src/protocols/shift/wiring.rs",
       "b1af2f41f08f51a8189c4bec609c949767bcf2d2086b5279ca7c2e39760e31c3", [
    (" as u64", " as u128"), ("u64::BITS", "u128::BITS"),
    ("`u64` index below `2^63`", "`u128` index below `2^127`"),
    ("< 64`", "< 128`"), ("≤ 41", "≤ 105"), ("at most 63 fit", "at most 127 fit"),
    ("the_widest_address_that_fits_is_63_bits", "original_address_still_fits"),
    ('#[should_panic(expected = "the wiring address needs 64 bits")]\n\tfn a_system_whose_address_does_not_fit_is_rejected()', 'fn wider_address_fits()'),
    ('let _ = WiringInfo::new(&empty_system(16, 26), InoutSegment::Public);',
     'let w = WiringInfo::new(&empty_system(17, 26), InoutSegment::Public);\n\t\tassert_eq!(w.hidden_segment().log_len(), 65);')])
paths = sorted(str(p.parent) for p in dst.glob("crates/*/Cargo.toml"))
(dst / "paths.toml").write_text("paths = " + json.dumps(paths) + "\n")
