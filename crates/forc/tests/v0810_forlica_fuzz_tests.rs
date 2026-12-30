//! `v0.8.10` Deterministic Seeded Forlica Compiler Fuzz Harness (`TEST-001`).
//!
//! Feeds 256 deterministically seeded valid and arbitrarily mutated Forlica programs through
//! `forc::compile_source` (lexer, parser, typechecker, IR lowering, Wasm codegen) asserting zero
//! panics or stack overflows on hostile inputs.

struct DetRng(u64);

impl DetRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_usize(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() as usize) % n
        }
    }
}

#[test]
fn test001_deterministic_fuzz_forlica_lexer_parser_and_typechecker_no_panics() {
    let mut rng = DetRng::new(0x0008_0010_F04C_F022);
    let seeds: &[&str] = &[
        r#"pragma forlica ^0.8.0;
contract Counter {
    uint64 public count;
    function inc() external { count = count + 1; }
}"#,
        r#"pragma forlica ^0.8.0;
contract ShieldedVault {
    noteset notes;
    function deposit(bytes32 cm, private bytes32 secret) external shielded {
        circuit {
            require(poseidon2(1, secret) == cm);
        }
        notes.insert(cm);
    }
}"#,
        r#"pragma forlica ^0.8.0;
contract AutoTimer {
    timer _t;
    uint64 public ticks;
    function arm() external {
        _t.cancel();
        _t = defer(block.timestamp + 60, 100000) {
            ticks += 1;
        };
    }
}"#,
        r#"pragma forlica ^0.8.0;
contract CustodyOut {
    function pay(uint128 amt, bytes memory env) external {
        custody.emitSealedOutput(amt, env);
    }
}"#,
    ];

    let tokens: &[&str] = &[
        "contract", "function", "external", "internal", "view", "shielded", "circuit", "noteset",
        "timer", "defer", "if", "else", "while", "return", "require", "mapping", "struct",
        "uint64", "uint128", "bytes32", "bytes", "bool", "tag32", "private", "memory", "{", "}",
        "(", ")", "[", "]", ";", ",", ".", "+", "-", "*", "/", "==", "!=", "=>", "\"str\"",
        "0xdead", "99999999999999999999999999999999999999999", "\0", "\n", "//", "/*", "*/",
    ];

    for i in 0..256usize {
        let mut src = if i < seeds.len() {
            // First verify every seed compiles cleanly without panic!
            let target = if i == 3 {
                forc::StorageTarget::Slots
            } else {
                forc::StorageTarget::Legacy
            };
            let res = forc::compile_for(seeds[i], None, target);
            assert!(res.is_ok(), "canonical seed {i} failed to compile: {:?}", res.err());
            continue;
        } else if i % 2 == 0 {
            // Structural mutation of valid Forlica source
            let base = seeds[i % seeds.len()].as_bytes().to_vec();
            let mut mutated = base;
            let ops = 1 + rng.next_usize(8);
            for _ in 0..ops {
                match rng.next_usize(4) {
                    0 if !mutated.is_empty() => {
                        let pos = rng.next_usize(mutated.len());
                        mutated[pos] = (rng.next_u64() & 0x7f) as u8;
                    }
                    1 if !mutated.is_empty() => {
                        let pos = rng.next_usize(mutated.len());
                        mutated.truncate(pos);
                    }
                    2 => {
                        let tok = tokens[rng.next_usize(tokens.len())];
                        let pos = rng.next_usize(mutated.len() + 1);
                        mutated.splice(pos..pos, tok.bytes());
                    }
                    _ if mutated.len() > 4 => {
                        let a = rng.next_usize(mutated.len());
                        let b = (a + 1 + rng.next_usize(16)).min(mutated.len());
                        mutated.drain(a..b);
                    }
                    _ => {}
                }
            }
            String::from_utf8_lossy(&mutated).into_owned()
        } else {
            // Token-soup synthetic program
            let count = 4 + rng.next_usize(40);
            let mut s = String::from("pragma forlica ^0.8.0;\n");
            for _ in 0..count {
                s.push_str(tokens[rng.next_usize(tokens.len())]);
                s.push(' ');
            }
            s
        };

        // Ensure compilation either returns Ok or Err cleanly — NEVER panics!
        if src.len() > 16_384 {
            src.truncate(16_384);
        }
        let _ = forc::compile_source(&src, None);
    }
}
