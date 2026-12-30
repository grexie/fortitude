//! On-demand WAT runtime helper snippets for Forlica `v0.8.0` (Solidity `0.8.x` parity + V13 host calls).
//!
//! Every helper is emitted strictly on demand (guarded by `uses_*` flags on `Codegen`) so existing
//! V7–V12 contracts emit zero extra bytes and stay well below the 65,536-byte deployment limit.

/// Clean, verified wrapping 256-bit add/sub/mul/neg + 128-bit truncate/sign-extend.
pub fn emit_unchecked_wide_helpers(out: &mut String) {
    out.push_str(
        r#"  (func $u256_add_wrap (param $a i32) (param $b i32) (result i32)
    (local $r i32) (local $i i32) (local $va i64) (local $vb i64) (local $s1 i64) (local $s2 i64) (local $c i64)
    (local.set $r (call $alloc (i32.const 32)))
    (loop $lp
      (local.set $va (i64.load (i32.add (local.get $a) (local.get $i))))
      (local.set $vb (i64.load (i32.add (local.get $b) (local.get $i))))
      (local.set $s1 (i64.add (local.get $va) (local.get $vb)))
      (local.set $s2 (i64.add (local.get $s1) (local.get $c)))
      (i64.store (i32.add (local.get $r) (local.get $i)) (local.get $s2))
      (local.set $c (i64.extend_i32_u (i32.or (i64.lt_u (local.get $s1) (local.get $va)) (i64.lt_u (local.get $s2) (local.get $s1)))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 32))))
    (local.get $r))
  (func $u256_sub_wrap (param $a i32) (param $b i32) (result i32)
    (local $r i32) (local $i i32) (local $va i64) (local $vb i64) (local $d1 i64) (local $d2 i64) (local $brw i64)
    (local.set $r (call $alloc (i32.const 32)))
    (loop $lp
      (local.set $va (i64.load (i32.add (local.get $a) (local.get $i))))
      (local.set $vb (i64.load (i32.add (local.get $b) (local.get $i))))
      (local.set $d1 (i64.sub (local.get $va) (local.get $vb)))
      (local.set $d2 (i64.sub (local.get $d1) (local.get $brw)))
      (i64.store (i32.add (local.get $r) (local.get $i)) (local.get $d2))
      (local.set $brw (i64.extend_i32_u (i32.or (i64.lt_u (local.get $va) (local.get $vb)) (i64.gt_u (local.get $d2) (local.get $d1)))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 32))))
    (local.get $r))
  (func $u256_mul_wrap (param $a i32) (param $b i32) (result i32)
    ;; Schoolbook 32-bit limbs mod 2^256 (8x8 low limbs)
    (local $r i32) (local $i i32) (local $j i32) (local $k i32) (local $acc i64) (local $carry i64)
    (local.set $r (call $b32_zero))
    (local.set $i (i32.const 0))
    (loop $outer
      (local.set $j (i32.const 0))
      (local.set $carry (i64.const 0))
      (block $inner_done
        (loop $inner
          (local.set $k (i32.add (local.get $i) (local.get $j)))
          (br_if $inner_done (i32.ge_u (local.get $k) (i32.const 8)))
          (local.set $acc
            (i64.add
              (i64.add
                (i64.load32_u (i32.add (local.get $r) (i32.shl (local.get $k) (i32.const 2))))
                (i64.mul
                  (i64.load32_u (i32.add (local.get $a) (i32.shl (local.get $i) (i32.const 2))))
                  (i64.load32_u (i32.add (local.get $b) (i32.shl (local.get $j) (i32.const 2))))))
              (local.get $carry)))
          (i32.store (i32.add (local.get $r) (i32.shl (local.get $k) (i32.const 2))) (i32.wrap_i64 (local.get $acc)))
          (local.set $carry (i64.shr_u (local.get $acc) (i64.const 32)))
          (local.set $j (i32.add (local.get $j) (i32.const 1)))
          (br_if $inner (i32.lt_u (local.get $j) (i32.const 8)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $outer (i32.lt_u (local.get $i) (i32.const 8))))
    (local.get $r))
  (func $i256_neg_wrap (param $a i32) (result i32)
    (call $u256_sub_wrap (call $b32_zero) (local.get $a)))
  (func $u128_mask (param $a i32) (result i32)
    (local $r i32)
    (local.set $r (call $b32_zero))
    (i64.store (local.get $r) (i64.load (local.get $a)))
    (i64.store offset=8 (local.get $r) (i64.load offset=8 (local.get $a)))
    (local.get $r))
  (func $i128_sext (param $a i32) (result i32)
    (local $r i32) (local $hi i64) (local $fill i64)
    (local.set $r (call $alloc (i32.const 32)))
    (i64.store (local.get $r) (i64.load (local.get $a)))
    (local.set $hi (i64.load offset=8 (local.get $a)))
    (i64.store offset=8 (local.get $r) (local.get $hi))
    (local.set $fill (select (i64.const -1) (i64.const 0) (i64.lt_s (local.get $hi) (i64.const 0))))
    (i64.store offset=16 (local.get $r) (local.get $fill))
    (i64.store offset=24 (local.get $r) (local.get $fill))
    (local.get $r))
"#,
    );
}

/// Wide 32-byte bitwise (`&`, `|`, `^`, `~`) helpers.
pub fn emit_wide_bitwise_helpers(out: &mut String) {
    out.push_str(
        r#"  (func $b32_and (param $a i32) (param $b i32) (result i32)
    (local $r i32) (local $i i32)
    (local.set $r (call $alloc (i32.const 32)))
    (loop $lp
      (i64.store (i32.add (local.get $r) (local.get $i))
        (i64.and (i64.load (i32.add (local.get $a) (local.get $i))) (i64.load (i32.add (local.get $b) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 32))))
    (local.get $r))
  (func $b32_or (param $a i32) (param $b i32) (result i32)
    (local $r i32) (local $i i32)
    (local.set $r (call $alloc (i32.const 32)))
    (loop $lp
      (i64.store (i32.add (local.get $r) (local.get $i))
        (i64.or (i64.load (i32.add (local.get $a) (local.get $i))) (i64.load (i32.add (local.get $b) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 32))))
    (local.get $r))
  (func $b32_xor (param $a i32) (param $b i32) (result i32)
    (local $r i32) (local $i i32)
    (local.set $r (call $alloc (i32.const 32)))
    (loop $lp
      (i64.store (i32.add (local.get $r) (local.get $i))
        (i64.xor (i64.load (i32.add (local.get $a) (local.get $i))) (i64.load (i32.add (local.get $b) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 32))))
    (local.get $r))
  (func $b32_not (param $a i32) (result i32)
    (local $r i32) (local $i i32)
    (local.set $r (call $alloc (i32.const 32)))
    (loop $lp
      (i64.store (i32.add (local.get $r) (local.get $i))
        (i64.xor (i64.load (i32.add (local.get $a) (local.get $i))) (i64.const -1)))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 32))))
    (local.get $r))
"#,
    );
}

/// Wide 256-bit shift helpers (`$u256_shl`, `$u256_shr`, `$i256_shr`) taking `(val_ptr: i32, shift_ptr_or_u64: i64)`.
pub fn emit_wide_shift_helpers(out: &mut String) {
    out.push_str(
        r#"  (func $u256_shl (param $a i32) (param $s i64) (result i32)
    (local $r i32) (local $w i32) (local $b i64) (local $i i32) (local $lo i64) (local $hi i64)
    (local.set $r (call $b32_zero))
    (if (i64.ge_u (local.get $s) (i64.const 256)) (then (return (local.get $r))))
    (local.set $w (i32.wrap_i64 (i64.div_u (local.get $s) (i64.const 64))))
    (local.set $b (i64.rem_u (local.get $s) (i64.const 64)))
    (local.set $i (i32.const 0))
    (loop $lp
      (if (i32.ge_u (local.get $i) (local.get $w))
        (then
          (local.set $lo (i64.load (i32.add (local.get $a) (i32.shl (i32.sub (local.get $i) (local.get $w)) (i32.const 3)))))
          (if (i64.eqz (local.get $b))
            (then (local.set $hi (local.get $lo)))
            (else
              (local.set $hi (i64.shl (local.get $lo) (local.get $b)))
              (if (i32.gt_u (local.get $i) (local.get $w))
                (then
                  (local.set $hi (i64.or (local.get $hi)
                    (i64.shr_u (i64.load (i32.add (local.get $a) (i32.shl (i32.sub (i32.sub (local.get $i) (local.get $w)) (i32.const 1)) (i32.const 3))))
                      (i64.sub (i64.const 64) (local.get $b)))))))))
          (i64.store (i32.add (local.get $r) (i32.shl (local.get $i) (i32.const 3))) (local.get $hi))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 4))))
    (local.get $r))
  (func $u256_shr (param $a i32) (param $s i64) (result i32)
    (local $r i32) (local $w i32) (local $b i64) (local $i i32) (local $src i32) (local $val i64)
    (local.set $r (call $b32_zero))
    (if (i64.ge_u (local.get $s) (i64.const 256)) (then (return (local.get $r))))
    (local.set $w (i32.wrap_i64 (i64.div_u (local.get $s) (i64.const 64))))
    (local.set $b (i64.rem_u (local.get $s) (i64.const 64)))
    (local.set $i (i32.const 0))
    (loop $lp
      (local.set $src (i32.add (local.get $i) (local.get $w)))
      (if (i32.lt_u (local.get $src) (i32.const 4))
        (then
          (local.set $val (i64.load (i32.add (local.get $a) (i32.shl (local.get $src) (i32.const 3)))))
          (if (i64.ne (local.get $b) (i64.const 0))
            (then
              (local.set $val (i64.shr_u (local.get $val) (local.get $b)))
              (if (i32.lt_u (i32.add (local.get $src) (i32.const 1)) (i32.const 4))
                (then
                  (local.set $val (i64.or (local.get $val)
                    (i64.shl (i64.load (i32.add (local.get $a) (i32.shl (i32.add (local.get $src) (i32.const 1)) (i32.const 3))))
                      (i64.sub (i64.const 64) (local.get $b)))))))))
          (i64.store (i32.add (local.get $r) (i32.shl (local.get $i) (i32.const 3))) (local.get $val))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 4))))
    (local.get $r))
  (func $i256_shr (param $a i32) (param $s i64) (result i32)
    (local $r i32) (local $neg i32) (local $w i32) (local $b i64) (local $i i32) (local $src i32) (local $val i64) (local $fill i64)
    (local.set $neg (i64.lt_s (i64.load offset=24 (local.get $a)) (i64.const 0)))
    (local.set $fill (select (i64.const -1) (i64.const 0) (local.get $neg)))
    (local.set $r (call $alloc (i32.const 32)))
    (i64.store (local.get $r) (local.get $fill))
    (i64.store offset=8 (local.get $r) (local.get $fill))
    (i64.store offset=16 (local.get $r) (local.get $fill))
    (i64.store offset=24 (local.get $r) (local.get $fill))
    (if (i64.ge_u (local.get $s) (i64.const 256)) (then (return (local.get $r))))
    (local.set $w (i32.wrap_i64 (i64.div_u (local.get $s) (i64.const 64))))
    (local.set $b (i64.rem_u (local.get $s) (i64.const 64)))
    (local.set $i (i32.const 0))
    (loop $lp
      (local.set $src (i32.add (local.get $i) (local.get $w)))
      (if (i32.lt_u (local.get $src) (i32.const 4))
        (then
          (local.set $val (i64.load (i32.add (local.get $a) (i32.shl (local.get $src) (i32.const 3)))))
          (if (i64.ne (local.get $b) (i64.const 0))
            (then
              (local.set $val (i64.shr_u (local.get $val) (local.get $b)))
              (if (i32.lt_u (i32.add (local.get $src) (i32.const 1)) (i32.const 4))
                (then
                  (local.set $val (i64.or (local.get $val)
                    (i64.shl (i64.load (i32.add (local.get $a) (i32.shl (i32.add (local.get $src) (i32.const 1)) (i32.const 3))))
                      (i64.sub (i64.const 64) (local.get $b))))))
                (else
                  (if (local.get $neg)
                    (then (local.set $val (i64.or (local.get $val) (i64.shl (i64.const -1) (i64.sub (i64.const 64) (local.get $b)))))))))))
          (i64.store (i32.add (local.get $r) (i32.shl (local.get $i) (i32.const 3))) (local.get $val))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $lp (i32.lt_u (local.get $i) (i32.const 4))))
    (local.get $r))
"#,
    );
}

/// Exponentiation helpers (`**`), checked & unchecked, for both scalar `u64` and wide `u256`.
pub fn emit_exp_helpers(out: &mut String, emit_wrap: bool) {
    out.push_str(
        r#"  (func $u64_exp (param $base i64) (param $exp i64) (param $max i64) (result i64)
    (local $res i64) (local $b i64) (local $e i64)
    (local.set $res (i64.const 1))
    (local.set $b (local.get $base))
    (local.set $e (local.get $exp))
    (block $done
      (loop $lp
        (br_if $done (i64.eqz (local.get $e)))
        (if (i64.ne (i64.and (local.get $e) (i64.const 1)) (i64.const 0))
          (then
            (local.set $res (call $u64_mul (local.get $res) (local.get $b) (local.get $max)))
            (br_if $done (global.get $reverted))))
        (local.set $e (i64.shr_u (local.get $e) (i64.const 1)))
        (br_if $done (i64.eqz (local.get $e)))
        (local.set $b (call $u64_mul (local.get $b) (local.get $b) (local.get $max)))
        (br_if $done (global.get $reverted))
        (br $lp)))
    (local.get $res))
  (func $u64_exp_wrap (param $base i64) (param $exp i64) (param $mask i64) (result i64)
    (local $res i64) (local $b i64) (local $e i64)
    (local.set $res (i64.and (i64.const 1) (local.get $mask)))
    (local.set $b (i64.and (local.get $base) (local.get $mask)))
    (local.set $e (local.get $exp))
    (block $done
      (loop $lp
        (br_if $done (i64.eqz (local.get $e)))
        (if (i64.ne (i64.and (local.get $e) (i64.const 1)) (i64.const 0))
          (then (local.set $res (i64.and (i64.mul (local.get $res) (local.get $b)) (local.get $mask)))))
        (local.set $e (i64.shr_u (local.get $e) (i64.const 1)))
        (br_if $done (i64.eqz (local.get $e)))
        (local.set $b (i64.and (i64.mul (local.get $b) (local.get $b)) (local.get $mask)))
        (br $lp)))
    (local.get $res))
  (func $u256_exp (param $base i32) (param $exp i32) (result i32)
    (local $res i32) (local $b i32) (local $e i64)
    (local.set $res (call $u256_from_u64 (i64.const 1)))
    (local.set $b (local.get $base))
    ;; If upper 192 bits of exponent are non-zero: base==0 -> 0, base==1 -> 1, else overflow!
    (if (i64.ne (i64.or (i64.load offset=8 (local.get $exp)) (i64.or (i64.load offset=16 (local.get $exp)) (i64.load offset=24 (local.get $exp)))) (i64.const 0))
      (then
        (if (i64.ne (call $b32_eq (local.get $base) (call $b32_zero)) (i64.const 0))
          (then (return (call $b32_zero))))
        (if (i64.ne (call $b32_eq (local.get $base) (local.get $res)) (i64.const 0))
          (then (return (local.get $res))))
        (return (call $u256_mul (call $u256_from_limbs (i64.const -1) (i64.const -1) (i64.const -1) (i64.const -1)) (call $u256_from_u64 (i64.const 2))))))
    (local.set $e (i64.load (local.get $exp)))
    (block $done
      (loop $lp
        (br_if $done (i64.eqz (local.get $e)))
        (if (i64.ne (i64.and (local.get $e) (i64.const 1)) (i64.const 0))
          (then
            (local.set $res (call $u256_mul (local.get $res) (local.get $b)))
            (br_if $done (global.get $reverted))))
        (local.set $e (i64.shr_u (local.get $e) (i64.const 1)))
        (br_if $done (i64.eqz (local.get $e)))
        (local.set $b (call $u256_mul (local.get $b) (local.get $b)))
        (br_if $done (global.get $reverted))
        (br $lp)))
    (local.get $res))
"#,
    );
    if emit_wrap {
        out.push_str(
            r#"  (func $u256_exp_wrap (param $base i32) (param $exp i32) (result i32)
    (local $res i32) (local $b i32) (local $w i32) (local $e i64) (local $rem i64) (local $bi i32) (local $has_hi i32)
    (local.set $res (call $u256_from_u64 (i64.const 1)))
    (local.set $b (local.get $base))
    (local.set $w (i32.const 0))
    (block $done
      (loop $wlp
        (local.set $e (i64.load (i32.add (local.get $exp) (i32.shl (local.get $w) (i32.const 3)))))
        ;; Check if any higher 64-bit limb beyond $w is non-zero (`[COMP-M01]` early exit).
        (local.set $rem (i64.const 0))
        (local.set $bi (i32.add (local.get $w) (i32.const 1)))
        (block $hd
          (loop $hl
            (br_if $hd (i32.ge_u (local.get $bi) (i32.const 4)))
            (local.set $rem (i64.or (local.get $rem) (i64.load (i32.add (local.get $exp) (i32.shl (local.get $bi) (i32.const 3))))))
            (local.set $bi (i32.add (local.get $bi) (i32.const 1)))
            (br $hl)))
        (local.set $has_hi (i64.ne (local.get $rem) (i64.const 0)))
        (br_if $done (i32.and (i64.eqz (local.get $e)) (i32.eqz (local.get $has_hi))))
        (local.set $bi (i32.const 0))
        (block $blp_done
          (loop $blp
            (br_if $blp_done (i32.ge_u (local.get $bi) (i32.const 64)))
            (br_if $done (i32.and (i64.eqz (local.get $e)) (i32.eqz (local.get $has_hi))))
            (if (i64.ne (i64.and (local.get $e) (i64.const 1)) (i64.const 0))
              (then (local.set $res (call $u256_mul_wrap (local.get $res) (local.get $b)))))
            (local.set $e (i64.shr_u (local.get $e) (i64.const 1)))
            (br_if $done (i32.and (i64.eqz (local.get $e)) (i32.eqz (local.get $has_hi))))
            (local.set $b (call $u256_mul_wrap (local.get $b) (local.get $b)))
            (local.set $bi (i32.add (local.get $bi) (i32.const 1)))
            (br $blp)))
        (local.set $w (i32.add (local.get $w) (i32.const 1)))
        (br_if $wlp (i32.lt_u (local.get $w) (i32.const 4)))))
    (local.get $res))
"#,
        );
    }
}

/// On-demand V13 cross-contract call (`call-contract` / `static-call`), `clone-contract` / `init-cloned`,
/// `crypto.blake3` / PQ signature verification, and `custody.*` host wrappers.
pub fn emit_v13_host_wrappers(
    out: &mut String,
    uses_call_contract: bool,
    uses_static_call: bool,
    uses_clone_contract: bool,
    uses_init_cloned: bool,
    uses_blake3: bool,
    uses_mldsa65: bool,
    uses_mldsa87: bool,
    uses_slh_dsa: bool,
    uses_custody: bool,
    err_sealed_env: Option<(u32, u32)>,
    uses_custody_notes: bool,
    uses_yul: bool,
) {
    let halted = if uses_yul {
        "(i32.or (global.get $reverted) (global.get $evm_early_return))"
    } else {
        "(global.get $reverted)"
    };
    if uses_call_contract {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_call_contract (param $target i32) (param $payload i32) (param $val128 i32) (param $catch_err i32) (result i32)
    (local $ret i32) (local $p i32) (local $l i32)
    (if {halted}
      (then
        (global.set $try_ok (i32.const 0))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_call_contract (local.get $target) (i32.const 32)
      (i32.add (local.get $payload) (i32.const 4)) (i32.load (local.get $payload))
      (local.get $val128) (select (i32.const 16) (i32.const 0) (i32.ne (local.get $val128) (i32.const 0)))
      (local.get $ret))
    (local.set $p (i32.load offset=4 (local.get $ret)))
    (local.set $l (i32.load offset=8 (local.get $ret)))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (global.set $try_ok (i32.const 1))
        (return (call $str_from_raw (local.get $p) (local.get $l))))
      (else
        (global.set $try_ok (i32.const 0))
        (global.set $try_err_buf (call $str_from_raw (local.get $p) (local.get $l)))
        (if (i32.eqz (local.get $catch_err))
          (then (call $set_revert (local.get $p) (local.get $l))))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))
"#,
        );
    }
    if uses_static_call {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_static_call (param $target i32) (param $payload i32) (param $catch_err i32) (result i32)
    (local $ret i32) (local $p i32) (local $l i32)
    (if {halted}
      (then
        (global.set $try_ok (i32.const 0))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_static_call (local.get $target) (i32.const 32)
      (i32.add (local.get $payload) (i32.const 4)) (i32.load (local.get $payload))
      (local.get $ret))
    (local.set $p (i32.load offset=4 (local.get $ret)))
    (local.set $l (i32.load offset=8 (local.get $ret)))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (global.set $try_ok (i32.const 1))
        (return (call $str_from_raw (local.get $p) (local.get $l))))
      (else
        (global.set $try_ok (i32.const 0))
        (global.set $try_err_buf (call $str_from_raw (local.get $p) (local.get $l)))
        (if (i32.eqz (local.get $catch_err))
          (then (call $set_revert (local.get $p) (local.get $l))))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))
"#,
        );
    }
    if uses_clone_contract {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_clone_contract (param $src i32) (param $salt i32) (param $init_pl i32) (result i32)
    (local $ret i32) (local $out i32)
    (if {halted} (then (return (call $b32_zero))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_clone_contract (local.get $src) (i32.const 32) (local.get $salt) (i32.const 32)
      (i32.add (local.get $init_pl) (i32.const 4)) (i32.load (local.get $init_pl))
      (local.get $ret))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (local.set $out (call $b32_zero))
        (call $memcpy (local.get $out) (i32.load offset=4 (local.get $ret)) (i32.const 32))
        (return (local.get $out)))
      (else
        (call $set_revert (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))
        (return (call $b32_zero))))
    (call $b32_zero))
"#,
        );
    }
    if uses_init_cloned {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_init_cloned (param $cloned i32) (param $init_pl i32) (result i32)
    (local $ret i32)
    (if {halted} (then (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_init_cloned (local.get $cloned) (i32.const 32)
      (i32.add (local.get $init_pl) (i32.const 4)) (i32.load (local.get $init_pl))
      (local.get $ret))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then (return (call $str_from_raw (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))))
      (else
        (call $set_revert (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))
"#,
        );
    }
    if uses_blake3 {
        out.push_str(
            r#"  (func $hash_blake3 (param $ptr i32) (param $len i32) (result i32)
    (local $ret i32) (local $out i32)
    (local.set $ret (call $alloc (i32.const 8)))
    (call $crypto_blake3 (local.get $ptr) (local.get $len) (local.get $ret))
    (local.set $out (call $b32_zero))
    (call $memcpy (local.get $out) (i32.load (local.get $ret)) (i32.const 32))
    (local.get $out))
"#,
        );
    }
    if uses_mldsa65 {
        out.push_str(
            r#"  (func $host_verify_mldsa65 (param $pk i32) (param $msg i32) (param $sig i32) (result i64)
    (i64.extend_i32_u (call $crypto_mldsa65_verify
      (i32.add (local.get $pk) (i32.const 4)) (i32.load (local.get $pk))
      (i32.add (local.get $msg) (i32.const 4)) (i32.load (local.get $msg))
      (i32.add (local.get $sig) (i32.const 4)) (i32.load (local.get $sig)))))
"#,
        );
    }
    if uses_mldsa87 {
        out.push_str(
            r#"  (func $host_verify_mldsa87 (param $pk i32) (param $msg i32) (param $sig i32) (result i64)
    (i64.extend_i32_u (call $crypto_mldsa87_verify
      (i32.add (local.get $pk) (i32.const 4)) (i32.load (local.get $pk))
      (i32.add (local.get $msg) (i32.const 4)) (i32.load (local.get $msg))
      (i32.add (local.get $sig) (i32.const 4)) (i32.load (local.get $sig)))))
"#,
        );
    }
    if uses_slh_dsa {
        out.push_str(
            r#"  (func $host_verify_slh_dsa (param $pk i32) (param $msg i32) (param $sig i32) (result i64)
    (i64.extend_i32_u (call $crypto_slh_dsa_verify
      (i32.add (local.get $pk) (i32.const 4)) (i32.load (local.get $pk))
      (i32.add (local.get $msg) (i32.const 4)) (i32.load (local.get $msg))
      (i32.add (local.get $sig) (i32.const 4)) (i32.load (local.get $sig)))))
"#,
        );
    }
    if uses_custody {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_custody_accept (result i32)
    (local $ret i32) (local $out i32)
    (if {halted} (then (return (call $b32_zero))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $custody_accept (local.get $ret))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (local.set $out (call $b32_zero))
        (call $memcpy (local.get $out) (i32.load offset=4 (local.get $ret)) (i32.const 16))
        (return (local.get $out)))
      (else
        (call $set_revert (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))
        (return (call $b32_zero))))
    (call $b32_zero))
  (func $host_custody_balances (result i32)
    (local $ret i32) (local $tup i32) (local $b0 i32) (local $b1 i32) (local $b2 i32)
    (local.set $ret (call $alloc (i32.const 24)))
    (call $custody_balances (local.get $ret))
    (local.set $b0 (call $b32_zero))
    (call $memcpy (local.get $b0) (i32.load (local.get $ret)) (i32.const 16))
    (local.set $b1 (call $b32_zero))
    (call $memcpy (local.get $b1) (i32.load offset=8 (local.get $ret)) (i32.const 16))
    (local.set $b2 (call $b32_zero))
    (call $memcpy (local.get $b2) (i32.load offset=16 (local.get $ret)) (i32.const 16))
    (local.set $tup (call $alloc (i32.const 24)))
    (i32.store (local.get $tup) (local.get $b0))
    (i32.store offset=8 (local.get $tup) (local.get $b1))
    (i32.store offset=16 (local.get $tup) (local.get $b2))
    (local.get $tup))
  (func $host_custody_burn (param $val128 i32)
    (local $ret i32)
    (if {halted} (then (return)))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $custody_burn (local.get $val128) (i32.const 16) (local.get $ret))
    (if (i32.ne (i32.load8_u (local.get $ret)) (i32.const 0))
      (then (call $set_revert (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret))))))
"#,
        );
    }
    if let Some((err_p, err_l)) = err_sealed_env {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_custody_emit_sealed_output (param $val128 i32) (param $env i32) (result i32)
    (local $ret i32) (local $base i32) (local $out i32)
    (if {halted} (then (return (call $b32_zero))))
    (if (i32.ne (i32.load (local.get $env)) (i32.const 1813))
      (then
        (call $set_revert (i32.const {err_p}) (i32.const {err_l}))
        (return (call $b32_zero))))
    (local.set $base (i32.add (local.get $env) (i32.const 4)))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $custody_emit_sealed_output
      (local.get $val128) (i32.const 16)
      (local.get $base) (i32.const 32)
      (i32.add (local.get $base) (i32.const 32)) (i32.const 32)
      (i32.add (local.get $base) (i32.const 64)) (i32.const 1569)
      (i32.add (local.get $base) (i32.const 1633)) (i32.const 180)
      (local.get $ret))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (local.set $out (call $b32_zero))
        (call $memcpy (local.get $out) (i32.load offset=4 (local.get $ret)) (i32.const 32))
        (return (local.get $out)))
      (else
        (call $set_revert (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))
        (return (call $b32_zero))))
    (call $b32_zero))
"#
        );
    }
    if uses_custody_notes {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_custody_accept_note (result i32)
    (local $ret i32) (local $out i32)
    (if {halted} (then (return (call $b32_zero))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $cnotes_accept (local.get $ret))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (local.set $out (call $b32_zero))
        (call $memcpy (local.get $out) (i32.load offset=4 (local.get $ret)) (i32.const 32))
        (return (local.get $out)))
      (else
        (call $set_revert (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))
        (return (call $b32_zero))))
    (call $b32_zero))
  (func $host_custody_forward_note (param $cm i32) (param $target i32) (param $payload i32) (result i32)
    (local $ret i32)
    (if {halted} (then (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $cnotes_forward (local.get $cm) (i32.const 32) (local.get $target) (i32.const 32)
      (i32.add (local.get $payload) (i32.const 4)) (i32.load (local.get $payload))
      (local.get $ret))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then (return (call $str_from_raw (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))))
      (else
        (call $set_revert (i32.load offset=4 (local.get $ret)) (i32.load offset=8 (local.get $ret)))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))
"#,
        );
    }
}

/// On-demand big-endian unsigned 32-byte lexical comparison (`FORLICA-001`) for `bytes32`/`tag32`/`bytes9..31`.
pub fn emit_b32_lt_helper(out: &mut String) {
    out.push_str(
        r#"  (func $b32_lt (param $a i32) (param $b i32) (result i64)
    (local $i i32) (local $ba i32) (local $bb i32)
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (i32.const 32)))
        (local.set $ba (i32.load8_u (i32.add (local.get $a) (local.get $i))))
        (local.set $bb (i32.load8_u (i32.add (local.get $b) (local.get $i))))
        (if (i32.ne (local.get $ba) (local.get $bb))
          (then (return (i64.extend_i32_u (i32.lt_u (local.get $ba) (local.get $bb))))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)))
    (i64.const 0))
"#,
    );
}

/// On-demand checked/unchecked range helpers for non-power-of-two wide integers (`uint72..uint248`, `int72..int248`, `FORLICA-007`).
pub fn emit_nonpow2_wide_helpers(out: &mut String, err_ovf: (u32, u32)) {
    use std::fmt::Write as _;
    let _ = write!(
        out,
        r#"  (func $u_wide_check (param $p i32) (param $n i32) (result i32)
    (local $i i32)
    (local.set $i (local.get $n))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (i32.const 32)))
        (if (i32.ne (i32.load8_u (i32.add (local.get $p) (local.get $i))) (i32.const 0))
          (then
            (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))
            (return (local.get $p))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)))
    (local.get $p))
  (func $i_wide_check (param $p i32) (param $n i32) (result i32)
    (local $i i32) (local $fill i32)
    (local.set $fill (select (i32.const 255) (i32.const 0)
      (i32.ge_u (i32.load8_u (i32.add (local.get $p) (i32.sub (local.get $n) (i32.const 1)))) (i32.const 128))))
    (local.set $i (local.get $n))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (i32.const 32)))
        (if (i32.ne (i32.load8_u (i32.add (local.get $p) (local.get $i))) (local.get $fill))
          (then
            (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))
            (return (local.get $p))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)))
    (local.get $p))
  (func $u256_to_i_wide_check (param $p i32) (param $n i32) (result i32)
    (if (i32.ge_u (i32.load8_u (i32.add (local.get $p) (i32.sub (local.get $n) (i32.const 1)))) (i32.const 128))
      (then
        (call $set_revert (i32.const {ovf_p}) (i32.const {ovf_l}))
        (return (local.get $p))))
    (call $u_wide_check (local.get $p) (local.get $n)))
  (func $u_wide_mask (param $p i32) (param $n i32) (result i32)
    (local $r i32)
    (local.set $r (call $b32_zero))
    (call $memcpy (local.get $r) (local.get $p) (local.get $n))
    (local.get $r))
  (func $i_wide_sext (param $p i32) (param $n i32) (result i32)
    (local $r i32) (local $i i32) (local $fill i32)
    (local.set $r (call $alloc (i32.const 32)))
    (call $memcpy (local.get $r) (local.get $p) (local.get $n))
    (local.set $fill (select (i32.const 255) (i32.const 0)
      (i32.ge_u (i32.load8_u (i32.add (local.get $r) (i32.sub (local.get $n) (i32.const 1)))) (i32.const 128))))
    (local.set $i (local.get $n))
    (block $done
      (loop $lp
        (br_if $done (i32.ge_u (local.get $i) (i32.const 32)))
        (i32.store8 (i32.add (local.get $r) (local.get $i)) (local.get $fill))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $lp)))
    (local.get $r))
"#,
        ovf_p = err_ovf.0,
        ovf_l = err_ovf.1
    );
}

/// On-demand gas-capped cross-contract host wrappers (`FORLICA-014`).
pub fn emit_v13_gas_host_wrappers(
    out: &mut String,
    uses_call_contract_gas: bool,
    uses_static_call_gas: bool,
    uses_delegate_call_gas: bool,
    uses_yul: bool,
) {
    let halted = if uses_yul {
        "(i32.or (global.get $reverted) (global.get $evm_early_return))"
    } else {
        "(global.get $reverted)"
    };
    if uses_call_contract_gas {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_call_contract_gas (param $target i32) (param $payload i32) (param $val128 i32) (param $gas_cap i64) (param $catch_err i32) (result i32)
    (local $ret i32) (local $p i32) (local $l i32)
    (if {halted}
      (then
        (global.set $try_ok (i32.const 0))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_call_contract_gas (local.get $target) (i32.const 32)
      (i32.add (local.get $payload) (i32.const 4)) (i32.load (local.get $payload))
      (local.get $val128) (select (i32.const 16) (i32.const 0) (i32.ne (local.get $val128) (i32.const 0)))
      (local.get $gas_cap) (local.get $ret))
    (local.set $p (i32.load offset=4 (local.get $ret)))
    (local.set $l (i32.load offset=8 (local.get $ret)))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (global.set $try_ok (i32.const 1))
        (return (call $str_from_raw (local.get $p) (local.get $l))))
      (else
        (global.set $try_ok (i32.const 0))
        (global.set $try_err_buf (call $str_from_raw (local.get $p) (local.get $l)))
        (if (i32.eqz (local.get $catch_err))
          (then (call $set_revert (local.get $p) (local.get $l))))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))
"#,
        );
    }
    if uses_static_call_gas {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_static_call_gas (param $target i32) (param $payload i32) (param $gas_cap i64) (param $catch_err i32) (result i32)
    (local $ret i32) (local $p i32) (local $l i32)
    (if {halted}
      (then
        (global.set $try_ok (i32.const 0))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_static_call_gas (local.get $target) (i32.const 32)
      (i32.add (local.get $payload) (i32.const 4)) (i32.load (local.get $payload))
      (local.get $gas_cap) (local.get $ret))
    (local.set $p (i32.load offset=4 (local.get $ret)))
    (local.set $l (i32.load offset=8 (local.get $ret)))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (global.set $try_ok (i32.const 1))
        (return (call $str_from_raw (local.get $p) (local.get $l))))
      (else
        (global.set $try_ok (i32.const 0))
        (global.set $try_err_buf (call $str_from_raw (local.get $p) (local.get $l)))
        (if (i32.eqz (local.get $catch_err))
          (then (call $set_revert (local.get $p) (local.get $l))))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))
"#,
        );
    }
    if uses_delegate_call_gas {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_delegate_call_gas_try (param $target i32) (param $payload i32) (param $gas_cap i64) (result i32)
    (local $ret i32) (local $p i32) (local $l i32)
    (if {halted}
      (then
        (global.set $try_ok (i32.const 0))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_delegate_call_gas (local.get $target) (i32.const 32)
      (i32.add (local.get $payload) (i32.const 4)) (i32.load (local.get $payload))
      (local.get $gas_cap) (local.get $ret))
    (local.set $p (i32.load offset=4 (local.get $ret)))
    (local.set $l (i32.load offset=8 (local.get $ret)))
    (if (i32.eqz (i32.load8_u (local.get $ret)))
      (then
        (global.set $try_ok (i32.const 1))
        (return (call $str_from_raw (local.get $p) (local.get $l))))
      (else
        (global.set $try_ok (i32.const 0))
        (global.set $try_err_buf (call $str_from_raw (local.get $p) (local.get $l)))
        (return (call $str_from_raw (i32.const 0) (i32.const 0)))))
    (call $str_from_raw (i32.const 0) (i32.const 0)))
"#,
        );
    }
}

/// Emits on-demand Protocol V15+ (`FIP-117`) deferred execution host wrappers:
/// - `$host_deferred` invokes `solid:chain-ctx/deferred@0.1.0::deferred`, reverts cleanly on host
///   `Err`, and returns a 32-byte `timer` handle (`defer_id`, or 32 zero bytes on inline execution).
/// - `$host_cancel_deferred` (emitted when `uses_cancel` is true) invokes `cancel-deferred`,
///   reverts cleanly on host `Err`, and returns `i64` (`1` if a pending timer was cancelled, `0` otherwise).
pub fn emit_v15_deferred_wrappers(
    out: &mut String,
    uses_deferred: bool,
    uses_cancel: bool,
    uses_is_pending: bool,
    uses_yul: bool,
) {
    if !uses_deferred && !uses_cancel && !uses_is_pending {
        return;
    }
    let halted = if uses_yul {
        "(i32.or (global.get $reverted) (global.get $evm_early_return))"
    } else {
        "(global.get $reverted)"
    };
    if uses_deferred {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_deferred (param $ts i64) (param $has_guard i32) (param $guard_op i32) (param $body_op i32) (param $params_buf i32) (param $gas_limit i64) (result i32)
    (local $ret i32) (local $p i32) (local $l i32) (local $pp i32) (local $pl i32) (local $out i32)
    (local.set $out (call $b32_zero))
    (if {halted} (then (return (local.get $out))))
    (if (local.get $params_buf)
      (then
        (local.set $pp (i32.add (local.get $params_buf) (i32.const 4)))
        (local.set $pl (i32.load (local.get $params_buf)))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_deferred
      (local.get $ts)
      (local.get $has_guard)
      (local.get $guard_op)
      (local.get $body_op)
      (local.get $pp)
      (local.get $pl)
      (local.get $gas_limit)
      (local.get $ret))
    (if (i32.ne (i32.load8_u (local.get $ret)) (i32.const 0))
      (then
        (local.set $p (i32.load offset=4 (local.get $ret)))
        (local.set $l (i32.load offset=8 (local.get $ret)))
        (call $set_revert (local.get $p) (local.get $l))
        (return (local.get $out))))
    (local.set $p (i32.load offset=4 (local.get $ret)))
    (local.set $l (i32.load offset=8 (local.get $ret)))
    (if (i32.eq (local.get $l) (i32.const 32))
      (then (call $memcpy (local.get $out) (local.get $p) (i32.const 32))))
    (local.get $out))
"#,
        );
    }
    if uses_cancel {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_cancel_deferred (param $id_ptr i32) (result i64)
    (local $ret i32) (local $p i32) (local $l i32)
    (if {halted} (then (return (i64.const 0))))
    (local.set $ret (call $alloc (i32.const 16)))
    (call $ctx_cancel_deferred (local.get $id_ptr) (i32.const 32) (local.get $ret))
    (if (i32.ne (i32.load8_u (local.get $ret)) (i32.const 0))
      (then
        (local.set $p (i32.load offset=4 (local.get $ret)))
        (local.set $l (i32.load offset=8 (local.get $ret)))
        (call $set_revert (local.get $p) (local.get $l))
        (return (i64.const 0))))
    (i64.extend_i32_u (i32.load8_u offset=4 (local.get $ret))))
"#,
        );
    }
    if uses_is_pending {
        use std::fmt::Write as _;
        let _ = write!(
            out,
            r#"  (func $host_is_deferred_pending (param $id_ptr i32) (result i64)
    (if {halted} (then (return (i64.const 0))))
    (i64.extend_i32_u (call $ctx_is_deferred_pending (local.get $id_ptr) (i32.const 32))))
"#,
        );
    }
}
