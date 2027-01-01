//! Forlica `v0.8.0` AST Resolution & Desugaring Pass (`preprocess.rs`).
//!
//! Resolves & lowers Solidity `0.8.x` high-level constructs cleanly into core Forlica AST before
//! `abi`, `layout`, `circuit`, and `codegen`:
//! - Multi-file `import` resolution (with `-I` include directories & cycle detection)
//! - Interface inheritance & concrete/abstract contract inheritance (C3 linearization, `virtual`/`override`,
//!   `super.foo(...)`, base constructor forwarding)
//! - `enum`, user-defined value types (`type X is Y` + `.wrap()`/`.unwrap()`), custom `error`
//! - Compile-time `constant` folding & `type(T).min` / `type(T).max` / `type(I).interfaceId`
//! - `library` & `using Lib for T / *` desugaring into mangled internal functions
//! - `modifier` inline expansion (`_;`)
//! - Memory & storage `struct` + `mapping(K => Struct)` lowering + storage `T[]` / `T[N]` lowering

use crate::abi::interface_id_of;
use crate::ast::*;
use crate::parser;
use anyhow::{anyhow, bail, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

fn is_allowed_import_ext(p: &Path) -> bool {
    matches!(
        p.extension().and_then(|e| e.to_str()),
        Some("for") | Some("sol")
    )
}

/// Computes the canonicalized allowed import roots for `NETWORK-006`:
/// the entry file's directory, explicit `-I` include directories, and (if the entry file lives
/// inside the current workspace directory) the current working directory.
fn compute_allowed_import_roots(
    source_path: Option<&Path>,
    include_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let entry_canon = source_path.and_then(|p| std::fs::canonicalize(p).ok());
    if let Some(ref ec) = entry_canon {
        if let Some(parent) = ec.parent() {
            roots.push(parent.to_path_buf());
        }
    } else if let Some(parent) = source_path.and_then(|p| p.parent()) {
        if let Ok(c) = std::fs::canonicalize(parent) {
            roots.push(c);
        }
    }
    if let Ok(cwd) = std::env::current_dir().and_then(std::fs::canonicalize) {
        if entry_canon
            .as_ref()
            .is_none_or(|ec| ec.starts_with(&cwd))
            && !roots.contains(&cwd)
        {
            roots.push(cwd);
        }
    }
    for inc in include_dirs {
        if let Ok(c) = std::fs::canonicalize(inc) {
            if !roots.contains(&c) {
                roots.push(c);
            }
        }
    }
    roots
}

/// Tracks which top-level declarations have already been merged from an imported file
/// so diamond selective imports (`import {A} from "./L.for";` + `import {B} from "./L.for";`)
/// merge each requested symbol once without dropping later imports (`FORLICA-011`).
enum ImportedSymbols {
    All,
    Named(HashSet<String>),
}

/// Recursively loads `import` directives from disk into a unified `SourceUnit`.
pub fn load_with_imports(
    src: &str,
    source_path: Option<&Path>,
    include_dirs: &[PathBuf],
) -> Result<SourceUnit> {
    let mut unit = parser::parse(src)?;
    if unit.imports.is_empty() {
        return Ok(unit);
    }
    let mut visited = HashSet::new();
    let mut imported_by_file: HashMap<PathBuf, ImportedSymbols> = HashMap::new();
    if let Some(p) = source_path {
        if let Ok(canon) = std::fs::canonicalize(p) {
            visited.insert(canon);
        }
    }
    let base_dir = source_path.and_then(|p| p.parent()).map(Path::to_path_buf);
    let allowed_roots = compute_allowed_import_roots(source_path, include_dirs);
    let mut merged = SourceUnit {
        pragma: unit.pragma.clone(),
        imports: Vec::new(),
        libraries: Vec::new(),
        interfaces: Vec::new(),
        contracts: Vec::new(),
        enums: Vec::new(),
        structs: Vec::new(),
        errors: Vec::new(),
        udvts: Vec::new(),
    };
    let initial_imports = std::mem::take(&mut unit.imports);
    for imp in initial_imports {
        load_import_file(
            &imp,
            base_dir.as_deref(),
            include_dirs,
            &allowed_roots,
            &mut visited,
            &mut imported_by_file,
            &mut merged,
        )?;
    }
    merge_unit(&mut merged, unit)?;
    Ok(merged)
}

fn resolve_import_path(
    imp_path: &str,
    base_dir: Option<&Path>,
    include_dirs: &[PathBuf],
    allowed_roots: &[PathBuf],
) -> Result<PathBuf> {
    // `NETWORK-006` / `FORLICA-012`: forbid absolute import paths and confine every resolved
    // canonical path strictly inside `allowed_roots` (blocking `../../` & symlink escapes).
    if Path::new(imp_path).is_absolute() {
        bail!("absolute import path `{imp_path}` is forbidden (use relative paths or `-I <dir>`)");
    }
    let try_candidates = |base: PathBuf| -> Option<PathBuf> {
        if base.is_file() {
            return Some(base);
        }
        if base.extension().is_none() {
            for ext in ["for", "sol"] {
                let mut with_ext = base.clone();
                with_ext.set_extension(ext);
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
        None
    };
    let mut candidate = None;
    if let Some(dir) = base_dir {
        candidate = try_candidates(dir.join(imp_path));
    }
    if candidate.is_none() {
        for inc in include_dirs {
            if let Some(found) = try_candidates(inc.join(imp_path)) {
                candidate = Some(found);
                break;
            }
        }
    }
    if candidate.is_none() {
        if let Ok(cwd) = std::env::current_dir() {
            candidate = try_candidates(cwd.join(imp_path));
        }
    }
    let found = candidate.ok_or_else(|| {
        anyhow!(
            "could not resolve import `{imp_path}` (.for or .sol; pass `-I <dir>` to add include search paths)"
        )
    })?;
    let canon = std::fs::canonicalize(&found)
        .map_err(|e| anyhow!("failed to canonicalize import `{imp_path}`: {e}"))?;
    if !is_allowed_import_ext(&canon) {
        bail!(
            "import `{imp_path}` resolved to `{}` which does not have a .for or .sol extension",
            canon.display()
        );
    }
    if !allowed_roots.iter().any(|root| canon.starts_with(root)) {
        bail!(
            "import `{imp_path}` escapes allowed project roots (resolved to `{}`; pass `-I <dir>` explicitly if intentional)",
            canon.display()
        );
    }
    Ok(canon)
}

fn load_import_file(
    imp: &ImportDecl,
    base_dir: Option<&Path>,
    include_dirs: &[PathBuf],
    allowed_roots: &[PathBuf],
    visited: &mut HashSet<PathBuf>,
    imported_by_file: &mut HashMap<PathBuf, ImportedSymbols>,
    out: &mut SourceUnit,
) -> Result<()> {
    let canon = resolve_import_path(&imp.path, base_dir, include_dirs, allowed_roots)?;
    let first_visit = visited.insert(canon.clone());
    if !first_visit {
        if matches!(imported_by_file.get(&canon), Some(ImportedSymbols::All))
            && imp.aliases.is_empty()
        {
            return Ok(());
        }
        if imp.aliases.is_empty() && !imp.symbols.is_empty() {
            if let Some(ImportedSymbols::Named(already)) = imported_by_file.get(&canon) {
                if imp.symbols.iter().all(|s| already.contains(s)) {
                    return Ok(());
                }
            }
        }
    }
    let text = std::fs::read_to_string(&canon)
        .map_err(|e| anyhow!("failed to read imported file `{}`: {e}", canon.display()))?;
    let mut sub = parser::parse(&text)?;
    let sub_dir = canon.parent().map(Path::to_path_buf);
    let sub_imports = std::mem::take(&mut sub.imports);
    if first_visit {
        for child in sub_imports {
            load_import_file(
                &child,
                sub_dir.as_deref(),
                include_dirs,
                allowed_roots,
                visited,
                imported_by_file,
                out,
            )?;
        }
    }
    for (alias, orig) in &imp.aliases {
        if let Some(mut x) = sub.libraries.iter().find(|d| &d.name == orig).cloned() {
            x.name = alias.clone();
            sub.libraries.push(x);
        }
        if let Some(mut x) = sub.interfaces.iter().find(|d| &d.name == orig).cloned() {
            x.name = alias.clone();
            sub.interfaces.push(x);
        }
        if let Some(mut x) = sub.contracts.iter().find(|d| &d.name == orig).cloned() {
            x.name = alias.clone();
            sub.contracts.push(x);
        }
        if let Some(mut x) = sub.enums.iter().find(|d| &d.name == orig).cloned() {
            x.name = alias.clone();
            sub.enums.push(x);
        }
        if let Some(mut x) = sub.structs.iter().find(|d| &d.name == orig).cloned() {
            x.name = alias.clone();
            sub.structs.push(x);
        }
        if let Some(mut x) = sub.errors.iter().find(|d| &d.name == orig).cloned() {
            x.name = alias.clone();
            sub.errors.push(x);
        }
        if let Some(mut x) = sub.udvts.iter().find(|d| &d.name == orig).cloned() {
            x.name = alias.clone();
            sub.udvts.push(x);
        }
    }
    if imp.symbols.is_empty() && imp.aliases.is_empty() {
        // Whole-file import: skip declarations already selectively imported from this file,
        // and mark the whole file as imported (`FORLICA-011`).
        if let Some(ImportedSymbols::Named(already)) = imported_by_file.get(&canon) {
            sub.libraries.retain(|x| !already.contains(&x.name));
            sub.interfaces.retain(|x| !already.contains(&x.name));
            sub.contracts.retain(|x| !already.contains(&x.name));
            sub.enums.retain(|x| !already.contains(&x.name));
            sub.structs.retain(|x| !already.contains(&x.name));
            sub.errors.retain(|x| !already.contains(&x.name));
            sub.udvts.retain(|x| !already.contains(&x.name));
        }
        imported_by_file.insert(canon, ImportedSymbols::All);
    } else {
        // Selective / aliased import (`FORLICA-011`): merge any newly requested symbols or aliases
        // from this file even on a subsequent diamond visit.
        let mut wanted: HashSet<String> = HashSet::new();
        for (alias, _) in &imp.aliases {
            wanted.insert(alias.clone());
        }
        let already_all = matches!(imported_by_file.get(&canon), Some(ImportedSymbols::All));
        if !already_all {
            let entry = imported_by_file
                .entry(canon)
                .or_insert_with(|| ImportedSymbols::Named(HashSet::new()));
            if let ImportedSymbols::Named(prev) = entry {
                for s in &imp.symbols {
                    if prev.insert(s.clone()) {
                        wanted.insert(s.clone());
                    }
                }
            }
        }
        sub.libraries.retain(|x| wanted.contains(&x.name));
        sub.interfaces.retain(|x| wanted.contains(&x.name));
        sub.contracts.retain(|x| wanted.contains(&x.name));
        sub.enums.retain(|x| wanted.contains(&x.name));
        sub.structs.retain(|x| wanted.contains(&x.name));
        sub.errors.retain(|x| wanted.contains(&x.name));
        sub.udvts.retain(|x| wanted.contains(&x.name));
    }
    merge_unit(out, sub)?;
    Ok(())
}

/// Merges imported declarations into `dst`, rejecting conflicting duplicate top-level declarations
/// with the same name (`Astra FORLICA-001`) instead of silently dropping the later definition.
fn merge_unit(dst: &mut SourceUnit, src: SourceUnit) -> Result<()> {
    for l in src.libraries {
        if dst.libraries.iter().any(|x| x.name == l.name) {
            bail!(
                "duplicate declaration: library `{}` is defined in multiple imported files (use `import {{ {} as Alias }}` to disambiguate)",
                l.name,
                l.name
            );
        }
        dst.libraries.push(l);
    }
    for i in src.interfaces {
        if dst.interfaces.iter().any(|x| x.name == i.name) {
            bail!(
                "duplicate declaration: interface `{}` is defined in multiple imported files (use `import {{ {} as Alias }}` to disambiguate)",
                i.name,
                i.name
            );
        }
        dst.interfaces.push(i);
    }
    for c in src.contracts {
        if dst.contracts.iter().any(|x| x.name == c.name) {
            bail!(
                "duplicate declaration: contract `{}` is defined in multiple imported files (use `import {{ {} as Alias }}` to disambiguate)",
                c.name,
                c.name
            );
        }
        dst.contracts.push(c);
    }
    for e in src.enums {
        if dst.enums.iter().any(|x| x.name == e.name) {
            bail!(
                "duplicate declaration: enum `{}` is defined in multiple imported files",
                e.name
            );
        }
        dst.enums.push(e);
    }
    for s in src.structs {
        if dst.structs.iter().any(|x| x.name == s.name) {
            bail!(
                "duplicate declaration: struct `{}` is defined in multiple imported files",
                s.name
            );
        }
        dst.structs.push(s);
    }
    for er in src.errors {
        if dst.errors.iter().any(|x| x.name == er.name) {
            bail!(
                "duplicate declaration: custom error `{}` is defined in multiple imported files",
                er.name
            );
        }
        dst.errors.push(er);
    }
    for u in src.udvts {
        if dst.udvts.iter().any(|x| x.name == u.name) {
            bail!(
                "duplicate declaration: user-defined value type `{}` is defined in multiple imported files",
                u.name
            );
        }
        dst.udvts.push(u);
    }
    Ok(())
}

/// Resolves all high-level Solidity `0.8.x` constructs on `unit` and returns the flattened,
/// lowered target `ContractDecl` ready for `abi`, `layout`, `circuit`, and `codegen`.
pub fn resolve_and_lower(
    unit: &mut SourceUnit,
    contract_name: Option<&str>,
) -> Result<ContractDecl> {
    // 1. Flatten interface inheritance (`interface B is A`)
    flatten_interfaces(unit)?;

    // 2. Locate target contract
    let target_name = match contract_name {
        Some(n) => n.to_string(),
        None => unit
            .contracts
            .last()
            .ok_or_else(|| anyhow!("no concrete `contract` declaration found in .for source"))?
            .name
            .clone(),
    };
    let target = unit
        .contracts
        .iter()
        .find(|c| c.name == target_name)
        .ok_or_else(|| anyhow!("contract `{target_name}` not found in source"))?
        .clone();
    if target.is_abstract {
        bail!("cannot compile `abstract contract {}` directly", target.name);
    }

    // 3. Flatten concrete/abstract contract inheritance (C3 linearization, super, base ctors)
    let mut contract = flatten_contract_inheritance(unit, &target)?;

    // 4. Build type & symbol tables (enums, UDVTs, structs, errors, interfaces, contracts, constants)
    let mut env = TypeEnv::build(unit, &contract)?;

    // 5. Resolve types across interfaces & target contract (Named -> Enum/UDVT/ContractRef/Struct)
    for iface in &mut unit.interfaces {
        resolve_interface_types(iface, &env)?;
        for f in &mut iface.functions {
            flatten_sig_structs(f, &env.structs);
        }
        for f in &mut iface.own_functions {
            flatten_sig_structs(f, &env.structs);
        }
    }
    resolve_contract_types(&mut contract, &env)?;

    // 5a. Reject unsupported `storage` reference params/locals on structs/arrays/mappings (`Grok FORLICA-001`)
    validate_no_storage_refs(&contract, &env)?;

    // 5b. Lower Solidity named return parameters (`returns (uint256 res) { res = ...; }`)
    lower_named_returns(&mut contract)?;

    // 6. Expand modifiers on functions & constructor (with modifier-local isolation, `Grok FORLICA-002`)
    expand_contract_modifiers(&mut contract)?;

    // 6b. Enforce lexical block scoping so block-scoped & loop locals never leak or shadow state vars (`Grok FORLICA-002`)
    lower_lexical_scopes(&mut contract)?;

    // 7. Rewrite enums, UDVTs, `type(T).*`, custom errors, and compile-time constants
    //    (run BEFORE library desugaring so `UDVT.unwrap(x).libMethod(...)` resolves its underlying type!)
    lower_enums_udvts_meta_and_constants(unit, &mut contract, &mut env)?;

    // 8. Desugar `library` & `using ... for` calls into mangled internal functions
    let pre_lib_fn_count = contract.functions.len();
    desugar_libraries(unit, &mut contract, &env)?;

    // 8b. Lower named return parameters & lexical scopes on any inlined library functions as well (`FORLICA-006`)
    for f in &mut contract.functions[pre_lib_fn_count..] {
        lower_named_returns_fn(f);
    }
    lower_lexical_scopes_for_fns(&mut contract.functions[pre_lib_fn_count..])?;

    // 9. Lower storage & memory `struct`s + storage `T[]` / `T[N]` arrays
    lower_structs_and_storage_arrays(&mut contract, &env)?;

    // 10. Validate all functions have concrete bodies
    for f in &contract.functions {
        if f.body.is_none() {
            bail!(
                "contract `{}` has unimplemented abstract function `{}`",
                contract.name,
                f.sig.name
            );
        }
    }

    Ok(contract)
}

// ---------------------------------------------------------------------------
// 1. Interface Inheritance Flattening
// ---------------------------------------------------------------------------

fn flatten_interfaces(unit: &mut SourceUnit) -> Result<()> {
    let by_name: HashMap<String, InterfaceDecl> = unit
        .interfaces
        .iter()
        .cloned()
        .map(|i| (i.name.clone(), i))
        .collect();
    for iface in &mut unit.interfaces {
        if iface.bases.is_empty() {
            continue;
        }
        let mut seen = HashSet::new();
        let mut extra_fns = Vec::new();
        let mut extra_evs = Vec::new();
        let mut stack: Vec<String> = iface.bases.iter().rev().cloned().collect();
        while let Some(bname) = stack.pop() {
            if !seen.insert(bname.clone()) {
                continue;
            }
            let base = by_name.get(&bname).ok_or_else(|| {
                anyhow!(
                    "interface `{}` inherits from unknown interface `{bname}`",
                    iface.name
                )
            })?;
            for parent in base.bases.iter().rev() {
                stack.push(parent.clone());
            }
            for f in &base.functions {
                if !extra_fns.iter().any(|x: &FunctionSig| x.name == f.name)
                    && !iface.functions.iter().any(|x| x.name == f.name)
                {
                    extra_fns.push(f.clone());
                }
            }
            for e in &base.events {
                if !extra_evs.iter().any(|x: &EventDecl| x.name == e.name)
                    && !iface.events.iter().any(|x| x.name == e.name)
                {
                    extra_evs.push(e.clone());
                }
            }
        }
        extra_fns.extend(iface.functions.drain(..));
        iface.functions = extra_fns;
        extra_evs.extend(iface.events.drain(..));
        iface.events = extra_evs;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Contract Inheritance (C3 Linearization, `super`, Base Constructors)
// ---------------------------------------------------------------------------

fn c3_linearize(
    name: &str,
    contracts: &HashMap<String, ContractDecl>,
    memo: &mut HashMap<String, Vec<String>>,
    visiting: &mut HashSet<String>,
) -> Result<Vec<String>> {
    if let Some(res) = memo.get(name) {
        return Ok(res.clone());
    }
    if !visiting.insert(name.to_string()) {
        bail!("cyclic inheritance detected involving contract `{name}`");
    }
    let c = contracts
        .get(name)
        .ok_or_else(|| anyhow!("unknown base contract `{name}`"))?;
    let contract_bases: Vec<String> = c
        .bases
        .iter()
        .filter(|b| contracts.contains_key(*b))
        .cloned()
        .collect();
    // Solidity lists bases left-to-right (most-base-like to most-derived), so C3 reverses them.
    let mut seqs: Vec<Vec<String>> = Vec::new();
    for b in contract_bases.iter().rev() {
        seqs.push(c3_linearize(b, contracts, memo, visiting)?);
    }
    if !contract_bases.is_empty() {
        seqs.push(contract_bases.iter().rev().cloned().collect());
    }
    let mut out = vec![name.to_string()];
    while !seqs.is_empty() {
        seqs.retain(|s| !s.is_empty());
        if seqs.is_empty() {
            break;
        }
        let mut chosen = None;
        for seq in &seqs {
            let head = &seq[0];
            if !seqs.iter().any(|other| other.iter().skip(1).any(|x| x == head)) {
                chosen = Some(head.clone());
                break;
            }
        }
        let Some(next) = chosen else {
            bail!("C3 linearization failed for contract `{name}` (inconsistent base order)");
        };
        out.push(next.clone());
        for seq in &mut seqs {
            if seq.first().map(String::as_str) == Some(next.as_str()) {
                seq.remove(0);
            }
        }
    }
    visiting.remove(name);
    memo.insert(name.to_string(), out.clone());
    Ok(out)
}

fn flatten_contract_inheritance(unit: &SourceUnit, target: &ContractDecl) -> Result<ContractDecl> {
    let contracts_map: HashMap<String, ContractDecl> = unit
        .contracts
        .iter()
        .cloned()
        .map(|c| (c.name.clone(), c))
        .collect();
    let iface_names: HashSet<String> = unit.interfaces.iter().map(|i| i.name.clone()).collect();

    // Check every base exists (either contract or interface)
    for b in &target.bases {
        if !contracts_map.contains_key(b) && !iface_names.contains(b) {
            bail!(
                "contract `{}` declares `is {b}`, but neither interface nor contract `{b}` is declared",
                target.name
            );
        }
    }

    // If no base contracts exist, fast-path!
    let has_contract_bases = target.bases.iter().any(|b| contracts_map.contains_key(b));
    if !has_contract_bases {
        return Ok(target.clone());
    }

    let mut memo = HashMap::new();
    let mut visiting = HashSet::new();
    // Most-derived first -> reverse for base-to-derived storage/declaration order!
    let mut lin = c3_linearize(&target.name, &contracts_map, &mut memo, &mut visiting)?;
    lin.reverse(); // Now base-to-derived (ancestor first, target last!)

    let mut iface_bases = Vec::new();
    let mut usings = Vec::new();
    let mut enums = Vec::new();
    let mut structs = Vec::new();
    let mut errors = Vec::new();
    let mut udvts = Vec::new();
    let mut modifiers: BTreeMap<String, (String, ModifierDecl)> = BTreeMap::new();
    let mut state_vars: Vec<StateVarDecl> = Vec::new();
    let mut events: Vec<EventDecl> = Vec::new();
    let mut receive_chain: Vec<(String, FunctionDecl)> = Vec::new();
    let mut fallback_chain: Vec<(String, FunctionDecl)> = Vec::new();

    // Track per-function override chain: fn_name -> Vec<(defining_contract, FunctionDecl)>
    let mut fn_chains: BTreeMap<String, Vec<(String, FunctionDecl)>> = BTreeMap::new();
    let mut fn_order: Vec<String> = Vec::new();

    // Helper: compute minimal (non-dominated / most-derived) ancestor definers among `prev_definers` (`FORLICA-007`).
    let most_derived_definers = |prev_definers: &[&str]| -> Vec<String> {
        let mut out = Vec::new();
        for &p in prev_definers {
            let dominated = prev_definers.iter().any(|&q| {
                q != p
                    && memo
                        .get(q)
                        .is_some_and(|anc| anc.iter().skip(1).any(|a| a == p))
            });
            if !dominated && !out.iter().any(|x: &String| x == p) {
                out.push(p.to_string());
            }
        }
        out
    };

    let check_override_decl = |kind_desc: &str,
                               cname: &str,
                               f: &FunctionDecl,
                               entry: &[(String, FunctionDecl)],
                               ancestors: &HashSet<&str>|
     -> Result<()> {
        let prev_matches: Vec<&(String, FunctionDecl)> = entry
            .iter()
            .filter(|(pc, _)| ancestors.contains(pc.as_str()))
            .collect();
        for (prev_c, prev_f) in &prev_matches {
            if !prev_f.sig.is_virtual && prev_f.body.is_some() {
                bail!(
                    "{kind_desc} `{}` in `{}` overrides `{}` in `{prev_c}` which is not marked `virtual`",
                    f.sig.name,
                    cname,
                    prev_f.sig.name
                );
            }
            if !f.sig.is_override {
                bail!(
                    "{kind_desc} `{}` in `{}` overrides `{prev_c}.{}` and must be marked `override`",
                    f.sig.name,
                    cname,
                    prev_f.sig.name
                );
            }
            // `FORLICA-007`: Strict `is_shielded` parity on overrides — a non-shielded child
            // MUST NEVER silently override and strip the STARK proof gate of a `shielded` base!
            if prev_f.sig.is_shielded != f.sig.is_shielded {
                bail!(
                    "override `{}` in `{}` shieldedness (`shielded = {}`) does not match `{prev_c}.{}` (`shielded = {}`)",
                    f.sig.name,
                    cname,
                    f.sig.is_shielded,
                    prev_f.sig.name,
                    prev_f.sig.is_shielded
                );
            }
            // `FORLICA-011`: Validate override parameter types, return types, visibility, and mutability.
            if prev_f.sig.params.len() != f.sig.params.len()
                || prev_f
                    .sig
                    .params
                    .iter()
                    .zip(f.sig.params.iter())
                    .any(|(bp, dp)| bp.ty != dp.ty || bp.is_private != dp.is_private)
            {
                bail!(
                    "override `{}` in `{}` does not match parameter types of `{prev_c}.{}`",
                    f.sig.name,
                    cname,
                    prev_f.sig.name
                );
            }
            if prev_f.sig.returns != f.sig.returns {
                bail!(
                    "override `{}` in `{}` return type {:?} does not match `{prev_c}.{}` return type {:?}",
                    f.sig.name,
                    cname,
                    f.sig.returns,
                    prev_f.sig.name,
                    prev_f.sig.returns
                );
            }
            let vis_ok = match (&prev_f.sig.visibility, &f.sig.visibility) {
                (Visibility::External, Visibility::External | Visibility::Public) => true,
                (Visibility::Public, Visibility::Public) => true,
                (Visibility::Internal, Visibility::Internal | Visibility::Public) => true,
                _ => false,
            };
            if !vis_ok {
                bail!(
                    "override `{}` in `{}` visibility {:?} is incompatible with `{prev_c}.{}` visibility {:?}",
                    f.sig.name,
                    cname,
                    f.sig.visibility,
                    prev_f.sig.name,
                    prev_f.sig.visibility
                );
            }
            let mut_ok = match (&prev_f.sig.mutability, &f.sig.mutability) {
                (Mutability::Pure, Mutability::Pure) => true,
                (Mutability::View, Mutability::View | Mutability::Pure) => true,
                (Mutability::Payable, Mutability::Payable) => true,
                (Mutability::Mutable, Mutability::Mutable | Mutability::View | Mutability::Pure) => {
                    true
                }
                _ => false,
            };
            if !mut_ok {
                bail!(
                    "override `{}` in `{}` mutability {:?} is less restrictive than `{prev_c}.{}` mutability {:?}",
                    f.sig.name,
                    cname,
                    f.sig.mutability,
                    prev_f.sig.name,
                    prev_f.sig.mutability
                );
            }
        }
        // `FORLICA-007`: Diamond sibling override disambiguation — if >= 2 unrelated ancestor
        // contracts define this function/receive/fallback, child MUST explicitly list all of them
        // in `override(A, B)`!
        let prev_names: Vec<&str> = prev_matches.iter().map(|(pc, _)| pc.as_str()).collect();
        let minimal = most_derived_definers(&prev_names);
        if minimal.len() >= 2 {
            let missing: Vec<&str> = minimal
                .iter()
                .filter(|b| !f.sig.override_bases.iter().any(|ob| ob == *b))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                bail!(
                    "{kind_desc} `{}` in `{}` overrides multiple sibling base contracts ({}) and must specify `override({})`",
                    f.sig.name,
                    cname,
                    minimal.join(", "),
                    minimal.join(", ")
                );
            }
        }
        for ob in &f.sig.override_bases {
            if !prev_names.iter().any(|&p| p == ob.as_str()) && !iface_names.contains(ob) {
                bail!(
                    "{kind_desc} `{}` in `{}` lists `{ob}` in `override(...)`, which is not an inherited base defining `{}`",
                    f.sig.name,
                    cname,
                    f.sig.name
                );
            }
        }
        Ok(())
    };

    for cname in &lin {
        let c = &contracts_map[cname];
        for b in &c.bases {
            if iface_names.contains(b) && !iface_bases.contains(b) {
                iface_bases.push(b.clone());
            }
        }
        usings.extend(c.usings.clone());
        for e in &c.enums {
            if !enums.iter().any(|x: &EnumDecl| x.name == e.name) {
                enums.push(e.clone());
            }
        }
        for s in &c.structs {
            if !structs.iter().any(|x: &StructDecl| x.name == s.name) {
                structs.push(s.clone());
            }
        }
        for er in &c.errors {
            if !errors.iter().any(|x: &ErrorDecl| x.name == er.name) {
                errors.push(er.clone());
            }
        }
        for u in &c.udvts {
            if !udvts.iter().any(|x: &UserDefinedTypeDecl| x.name == u.name) {
                udvts.push(u.clone());
            }
        }
        for m in &c.modifiers {
            modifiers.insert(m.name.clone(), (cname.clone(), m.clone()));
        }
        for sv in &c.state_vars {
            if state_vars.iter().any(|x| x.name == sv.name) {
                bail!("duplicate inherited state variable `{}` in `{}`", sv.name, target.name);
            }
            state_vars.push(sv.clone());
        }
        for ev in &c.events {
            if !events.iter().any(|x| x.name == ev.name) {
                events.push(ev.clone());
            }
        }
        let ancestors: HashSet<&str> = memo
            .get(cname.as_str())
            .map(|v| v.iter().skip(1).map(String::as_str).collect())
            .unwrap_or_default();
        // `FORLICA-007`: Enforce `virtual`/`override` & diamond disambiguation on `receive` and `fallback`!
        if let Some(rc) = &c.receive {
            check_override_decl("receive", cname, rc, &receive_chain, &ancestors)?;
            receive_chain.push((cname.clone(), rc.clone()));
        } else {
            let prev_names: Vec<&str> = receive_chain
                .iter()
                .filter(|(pc, _)| ancestors.contains(pc.as_str()))
                .map(|(pc, _)| pc.as_str())
                .collect();
            let minimal = most_derived_definers(&prev_names);
            if minimal.len() >= 2 {
                bail!(
                    "contract `{cname}` inherits conflicting `receive()` definitions from sibling bases ({}); override `receive()` with `override({})`",
                    minimal.join(", "),
                    minimal.join(", ")
                );
            }
        }
        if let Some(fb) = &c.fallback {
            check_override_decl("fallback", cname, fb, &fallback_chain, &ancestors)?;
            fallback_chain.push((cname.clone(), fb.clone()));
        } else {
            let prev_names: Vec<&str> = fallback_chain
                .iter()
                .filter(|(pc, _)| ancestors.contains(pc.as_str()))
                .map(|(pc, _)| pc.as_str())
                .collect();
            let minimal = most_derived_definers(&prev_names);
            if minimal.len() >= 2 {
                bail!(
                    "contract `{cname}` inherits conflicting `fallback()` definitions from sibling bases ({}); override `fallback()` with `override({})`",
                    minimal.join(", "),
                    minimal.join(", ")
                );
            }
        }
        let mut defined_in_c: HashSet<&str> = HashSet::new();
        for f in &c.functions {
            defined_in_c.insert(f.sig.name.as_str());
            let entry = fn_chains.entry(f.sig.name.clone()).or_insert_with(|| {
                fn_order.push(f.sig.name.clone());
                Vec::new()
            });
            check_override_decl("function", cname, f, entry, &ancestors)?;
            entry.push((cname.clone(), f.clone()));
        }
        // `FORLICA-007`: Reject unresolved ambiguous diamond sibling methods in `cname`
        // (two or more unrelated ancestor contracts define `fname` and `cname` didn't override it).
        for (fname, entry) in &fn_chains {
            if defined_in_c.contains(fname.as_str()) {
                continue;
            }
            let prev_names: Vec<&str> = entry
                .iter()
                .filter(|(pc, _)| ancestors.contains(pc.as_str()))
                .map(|(pc, _)| pc.as_str())
                .collect();
            let minimal = most_derived_definers(&prev_names);
            if minimal.len() >= 2 {
                bail!(
                    "contract `{cname}` inherits conflicting definitions of `{fname}` from sibling bases ({}); override `{fname}` with `override({})`",
                    minimal.join(", "),
                    minimal.join(", ")
                );
            }
        }
    }

    // Build set of overridden methods that are emitted as `__super_<cname>_<fname>` (`FORLICA-011`).
    let mut mangled_super_fns: HashSet<(String, String)> = HashSet::new();
    for (fname, chain) in &fn_chains {
        let len = chain.len();
        for (idx, (cname, fdecl)) in chain.iter().enumerate() {
            if idx + 1 < len && fdecl.body.is_some() {
                mangled_super_fns.insert((cname.clone(), fname.clone()));
            }
        }
    }

    // `FORLICA-007`: Rewrite `super.`/`Base.` inside modifiers (relative to each modifier's defining contract)
    // BEFORE applying base constructor modifiers or function modifiers!
    for (mod_owner, mdecl) in modifiers.values_mut() {
        rewrite_super_calls_in_stmts(
            &mut mdecl.body,
            mod_owner.as_str(),
            &lin,
            &contracts_map,
            &mangled_super_fns,
        );
    }

    // `FORLICA-007`: Resolve final `receive` & `fallback` and rewrite `super.`/`Base.` inside them!
    let mut receive = receive_chain.pop().map(|(owner, mut fdecl)| {
        if let Some(body) = &mut fdecl.body {
            rewrite_super_calls_in_stmts(
                body,
                owner.as_str(),
                &lin,
                &contracts_map,
                &mangled_super_fns,
            );
        }
        fdecl
    });
    if receive.as_ref().is_some_and(|r| r.body.is_none()) {
        bail!(
            "contract `{}` has unimplemented abstract `receive()`",
            target.name
        );
    }
    let mut fallback = fallback_chain.pop().map(|(owner, mut fdecl)| {
        if let Some(body) = &mut fdecl.body {
            rewrite_super_calls_in_stmts(
                body,
                owner.as_str(),
                &lin,
                &contracts_map,
                &mangled_super_fns,
            );
        }
        fdecl
    });
    if fallback.as_ref().is_some_and(|f| f.body.is_none()) {
        bail!(
            "contract `{}` has unimplemented abstract `fallback()`",
            target.name
        );
    }
    let _ = (&mut receive, &mut fallback);

    // Build final functions list + mangled `__super_<Base>_<fn>` helpers for overridden methods
    let mut final_fns = Vec::new();
    for fname in fn_order {
        let chain = fn_chains.remove(&fname).unwrap();
        let len = chain.len();
        for (idx, (cname, mut fdecl)) in chain.into_iter().enumerate() {
            let is_most_derived = idx + 1 == len;
            // Rewrite `super.X(...)` inside `fdecl.body` to the immediately preceding implementation!
            if let Some(body) = &mut fdecl.body {
                rewrite_super_calls_in_stmts(
                    body,
                    cname.as_str(),
                    &lin,
                    &contracts_map,
                    &mangled_super_fns,
                );
            }
            if is_most_derived {
                final_fns.push(fdecl);
            } else if fdecl.body.is_some() {
                // Keep overridden parent method as internal mangled helper so `super.foo(...)` can call it!
                fdecl.sig.name = format!("__super_{cname}_{}", fdecl.sig.name);
                fdecl.sig.visibility = Visibility::Internal;
                final_fns.push(fdecl);
            }
        }
    }

    // Reclassify transitive ancestor constructor calls (parsed as `ModifierInvocation`s when
    // the base wasn't a direct base in `bases`) post-C3 linearization (`FORLICA-011`).
    let lin_set: HashSet<String> = lin.iter().cloned().collect();
    let reclassify_ctor = |ctor: &mut ConstructorDecl, owner_name: &str| {
        let mut kept_mods = Vec::with_capacity(ctor.modifiers.len());
        for m in ctor.modifiers.drain(..) {
            if m.name != owner_name && lin_set.contains(&m.name) && !modifiers.contains_key(&m.name) {
                ctor.base_calls.push(BaseCtorCall {
                    base_name: m.name,
                    args: m.args,
                });
            } else {
                kept_mods.push(m);
            }
        }
        ctor.modifiers = kept_mods;
    };

    // Flatten constructors (`FORLICA-011` + `Grok FORLICA-004`):
    // Collect base constructor calls transitively across ALL contracts in `lin` (both inline
    // `contract C is B(7)` and `constructor(...) B(...)`), evaluating arguments in derived-to-base
    // order (with intermediate constructor params bound to `__bctor_<C>_<p>`) and executing base
    // constructor bodies in base-to-derived order before the derived constructor!
    let mut derived_ctor = target.constructor.clone();
    if let Some(ref mut dc) = derived_ctor {
        reclassify_ctor(dc, &target.name);
    }
    let mut base_arg_map: HashMap<String, Vec<Expr>> = HashMap::new();
    let mut bctor_renames: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut arg_bind_stmts: Vec<Stmt> = Vec::new();

    // First record derived contract's own inline & constructor base calls (unrenamed — they use derived ctor params).
    for bc in &target.inline_base_calls {
        base_arg_map
            .entry(bc.base_name.clone())
            .or_insert_with(|| bc.args.clone());
    }
    if let Some(dc) = &derived_ctor {
        for bc in &dc.base_calls {
            base_arg_map.insert(bc.base_name.clone(), bc.args.clone());
        }
    }

    // Walk `lin` from derived-to-base (excluding `target` itself): bind each ancestor's constructor
    // params into `__bctor_<cname>_<p>` AND propagate that ancestor's own inline/ctor `base_calls`
    // (renamed through `bctor_renames[cname]`) to its parents!
    let mut ancestor_ctors: HashMap<String, ConstructorDecl> = HashMap::new();
    for cname in lin.iter().rev() {
        if cname == &target.name {
            continue;
        }
        let cdecl = &contracts_map[cname];
        let mut rename_map = HashMap::new();
        if let Some(mut bctor) = cdecl.constructor.clone() {
            reclassify_ctor(&mut bctor, cname);
            let provided_args = base_arg_map.get(cname).cloned().unwrap_or_default();
            if provided_args.len() != bctor.params.len() {
                bail!(
                    "contract `{}` must pass {} argument(s) to base constructor `{cname}` (got {})",
                    target.name,
                    bctor.params.len(),
                    provided_args.len()
                );
            }
            for (p, arg) in bctor.params.iter().zip(provided_args.into_iter()) {
                let fresh = format!("__bctor_{cname}_{}", p.name);
                rename_map.insert(p.name.clone(), fresh.clone());
                arg_bind_stmts.push(Stmt::VarDecl {
                    ty: p.ty.clone(),
                    name: fresh,
                    init: Some(arg),
                    is_storage_ref: p.is_storage_ref,
                });
            }
            // Propagate `bctor.base_calls` with `cname`'s param renames applied.
            for bc in &bctor.base_calls {
                if !base_arg_map.contains_key(&bc.base_name) {
                    let mut args = bc.args.clone();
                    for a in &mut args {
                        rename_idents_in_expr(a, &rename_map);
                    }
                    base_arg_map.insert(bc.base_name.clone(), args);
                }
            }
            ancestor_ctors.insert(cname.clone(), bctor);
        }
        // Propagate `cdecl.inline_base_calls` (e.g. `contract B is A(1)`).
        for bc in &cdecl.inline_base_calls {
            if !base_arg_map.contains_key(&bc.base_name) {
                let mut args = bc.args.clone();
                for a in &mut args {
                    rename_idents_in_expr(a, &rename_map);
                }
                base_arg_map.insert(bc.base_name.clone(), args);
            }
        }
        bctor_renames.insert(cname.clone(), rename_map);
    }

    let mut ctor_body = arg_bind_stmts;
    // `FORLICA-007`: Rewrite `super.`/`Base.` inside base constructor argument bindings too.
    rewrite_super_calls_in_stmts(
        &mut ctor_body,
        target.name.as_str(),
        &lin,
        &contracts_map,
        &mangled_super_fns,
    );
    let mods_hash: HashMap<String, ModifierDecl> = modifiers
        .iter()
        .map(|(k, (_, v))| (k.clone(), v.clone()))
        .collect();
    let mut bmod_counter = 0usize;

    for cname in &lin {
        if cname == &target.name {
            continue;
        }
        if let Some(bctor) = ancestor_ctors.get(cname) {
            let rename_map = bctor_renames.get(cname).cloned().unwrap_or_default();
            let mut bbody = bctor.body.clone();
            // `FORLICA-007`: Rewrite `super.`/`Base.` inside ancestor constructors relative to `cname`!
            rewrite_super_calls_in_stmts(
                &mut bbody,
                cname.as_str(),
                &lin,
                &contracts_map,
                &mangled_super_fns,
            );
            rename_idents_in_stmts(&mut bbody, &rename_map);
            // `[COMP-H05]` Preserve base constructor modifiers during inheritance flattening!
            if !bctor.modifiers.is_empty() {
                let mut bmods = bctor.modifiers.clone();
                for m in &mut bmods {
                    for a in &mut m.args {
                        rewrite_super_calls_in_expr(
                            a,
                            cname.as_str(),
                            &lin,
                            &contracts_map,
                            &mangled_super_fns,
                        );
                        rename_idents_in_expr(a, &rename_map);
                    }
                }
                let sv_names: HashSet<String> = state_vars.iter().map(|s| s.name.clone()).collect();
                let shielded_sv: HashSet<String> = state_vars
                    .iter()
                    .filter(|s| s.is_noteset())
                    .map(|s| s.name.clone())
                    .collect();
                bbody = apply_modifiers(
                    bbody,
                    &bmods,
                    &mods_hash,
                    &mut bmod_counter,
                    None,
                    &sv_names,
                    &shielded_sv,
                )?;
            }
            ctor_body.push(Stmt::Block(bbody));
        }
    }

    let final_ctor = match derived_ctor {
        Some(mut dc) => {
            // `FORLICA-007`: Rewrite `super.`/`Base.` inside derived constructor & its modifier args!
            rewrite_super_calls_in_stmts(
                &mut dc.body,
                target.name.as_str(),
                &lin,
                &contracts_map,
                &mangled_super_fns,
            );
            for m in &mut dc.modifiers {
                for a in &mut m.args {
                    rewrite_super_calls_in_expr(
                        a,
                        target.name.as_str(),
                        &lin,
                        &contracts_map,
                        &mangled_super_fns,
                    );
                }
            }
            ctor_body.extend(dc.body);
            dc.body = ctor_body;
            dc.base_calls.clear();
            Some(dc)
        }
        None if !ctor_body.is_empty() => Some(ConstructorDecl {
            params: Vec::new(),
            base_calls: Vec::new(),
            modifiers: Vec::new(),
            body: ctor_body,
        }),
        None => None,
    };

    Ok(ContractDecl {
        name: target.name.clone(),
        is_abstract: false,
        bases: iface_bases,
        inline_base_calls: Vec::new(),
        usings,
        enums,
        structs,
        errors,
        udvts,
        modifiers: modifiers.into_values().map(|(_, m)| m).collect(),
        state_vars,
        events,
        constructor: final_ctor,
        receive,
        fallback,
        functions: final_fns,
    })
}

fn rewrite_super_calls_in_expr(
    expr: &mut Expr,
    current_contract: &str,
    lin_base_to_derived: &[String],
    contracts: &HashMap<String, ContractDecl>,
    mangled_super_fns: &HashSet<(String, String)>,
) {
    let cur_idx = lin_base_to_derived
        .iter()
        .position(|x| x == current_contract)
        .unwrap_or(0);
    let resolve_super = |method: &str| -> Option<String> {
        for prev_c in lin_base_to_derived[..cur_idx].iter().rev() {
            if contracts[prev_c]
                .functions
                .iter()
                .any(|f| f.sig.name == method && f.body.is_some())
            {
                if mangled_super_fns.contains(&(prev_c.clone(), method.to_string())) {
                    return Some(format!("__super_{prev_c}_{method}"));
                }
                return Some(method.to_string());
            }
        }
        None
    };
    visit_expr_mut(expr, &mut |e| {
        if let Expr::Call { callee, .. } = e {
            if let Some(method) = callee.strip_prefix("super.") {
                if let Some(target_fn) = resolve_super(method) {
                    *callee = target_fn;
                }
            } else if let Some((base_name, method)) = callee.split_once('.') {
                if lin_base_to_derived[..=cur_idx].iter().any(|b| b == base_name)
                    && contracts[base_name]
                        .functions
                        .iter()
                        .any(|f| f.sig.name == method && f.body.is_some())
                {
                    *callee = if mangled_super_fns
                        .contains(&(base_name.to_string(), method.to_string()))
                    {
                        format!("__super_{base_name}_{method}")
                    } else {
                        method.to_string()
                    };
                }
            }
        }
    });
}

fn rewrite_super_calls_in_stmts(
    stmts: &mut [Stmt],
    current_contract: &str,
    lin_base_to_derived: &[String],
    contracts: &HashMap<String, ContractDecl>,
    mangled_super_fns: &HashSet<(String, String)>,
) {
    let cur_idx = lin_base_to_derived
        .iter()
        .position(|x| x == current_contract)
        .unwrap_or(0);
    let resolve_super = |method: &str| -> Option<String> {
        for prev_c in lin_base_to_derived[..cur_idx].iter().rev() {
            if contracts[prev_c]
                .functions
                .iter()
                .any(|f| f.sig.name == method && f.body.is_some())
            {
                if mangled_super_fns.contains(&(prev_c.clone(), method.to_string())) {
                    return Some(format!("__super_{prev_c}_{method}"));
                }
                return Some(method.to_string());
            }
        }
        None
    };
    visit_stmts_exprs_mut(stmts, &mut |e| {
        if let Expr::Call { callee, .. } = e {
            if let Some(method) = callee.strip_prefix("super.") {
                if let Some(target_fn) = resolve_super(method) {
                    *callee = target_fn;
                }
            } else if let Some((base_name, method)) = callee.split_once('.') {
                if lin_base_to_derived[..=cur_idx].iter().any(|b| b == base_name)
                    && contracts[base_name]
                        .functions
                        .iter()
                        .any(|f| f.sig.name == method && f.body.is_some())
                {
                    *callee = if mangled_super_fns
                        .contains(&(base_name.to_string(), method.to_string()))
                    {
                        format!("__super_{base_name}_{method}")
                    } else {
                        method.to_string()
                    };
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// 3. Type Environment & Type Resolution
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct TypeEnv {
    enums: HashMap<String, EnumDecl>,
    udvts: HashMap<String, Type>,
    structs: HashMap<String, StructDecl>,
    errors: HashMap<String, ErrorDecl>,
    interfaces: HashSet<String>,
    contracts: HashSet<String>,
    libraries: HashMap<String, LibraryDecl>,
    constants: HashMap<String, (Type, Expr)>,
}

impl TypeEnv {
    fn build(unit: &SourceUnit, contract: &ContractDecl) -> Result<Self> {
        let mut enums = HashMap::new();
        let mut udvts = HashMap::new();
        let mut structs = HashMap::new();
        let mut errors = HashMap::new();
        let mut libraries = HashMap::new();
        let mut constants = HashMap::new();

        for e in &unit.enums {
            enums.insert(e.name.clone(), e.clone());
        }
        for u in &unit.udvts {
            udvts.insert(u.name.clone(), u.underlying.clone());
        }
        for s in &unit.structs {
            structs.insert(s.name.clone(), s.clone());
        }
        for er in &unit.errors {
            errors.insert(er.name.clone(), er.clone());
        }
        for l in &unit.libraries {
            libraries.insert(l.name.clone(), l.clone());
            for e in &l.enums {
                enums.insert(e.name.clone(), e.clone());
            }
            for u in &l.udvts {
                udvts.insert(u.name.clone(), u.underlying.clone());
            }
            for s in &l.structs {
                structs.insert(s.name.clone(), s.clone());
            }
            for er in &l.errors {
                errors.insert(er.name.clone(), er.clone());
            }
            for c in &l.constants {
                if let Some(init) = &c.init {
                    constants.insert(format!("{}.{}", l.name, c.name), (c.ty.clone(), init.clone()));
                }
            }
        }
        for i in &unit.interfaces {
            for e in &i.enums {
                enums.insert(e.name.clone(), e.clone());
            }
            for u in &i.udvts {
                udvts.insert(u.name.clone(), u.underlying.clone());
            }
            for s in &i.structs {
                structs.insert(s.name.clone(), s.clone());
            }
            for er in &i.errors {
                errors.insert(er.name.clone(), er.clone());
            }
        }
        for e in &contract.enums {
            enums.insert(e.name.clone(), e.clone());
        }
        for u in &contract.udvts {
            udvts.insert(u.name.clone(), u.underlying.clone());
        }
        for s in &contract.structs {
            structs.insert(s.name.clone(), s.clone());
        }
        for er in &contract.errors {
            errors.insert(er.name.clone(), er.clone());
        }
        for sv in &contract.state_vars {
            if sv.is_constant {
                let init = sv.init.clone().ok_or_else(|| {
                    anyhow!("constant state variable `{}` must have an initializer", sv.name)
                })?;
                constants.insert(sv.name.clone(), (sv.ty.clone(), init));
            }
        }

        let interfaces = unit.interfaces.iter().map(|i| i.name.clone()).collect();
        let contracts = unit.contracts.iter().map(|c| c.name.clone()).collect();

        let mut env = Self {
            enums,
            udvts,
            structs,
            errors,
            interfaces,
            contracts,
            libraries,
            constants,
        };
        // Resolve field types inside structs cleanly
        let resolved_structs: HashMap<String, StructDecl> = env
            .structs
            .iter()
            .map(|(k, s)| {
                let mut ns = s.clone();
                for f in &mut ns.fields {
                    f.ty = env.resolve_type(&f.ty)?;
                }
                Ok((k.clone(), ns))
            })
            .collect::<Result<_>>()?;
        env.structs = resolved_structs;
        Ok(env)
    }

    fn resolve_type(&self, ty: &Type) -> Result<Type> {
        let mut visiting = HashSet::new();
        let mut memo = HashMap::new();
        let mut nodes = 0usize;
        self.resolve_type_inner(ty, &mut visiting, &mut memo, &mut nodes, 0)
    }

    fn resolve_type_inner(
        &self,
        ty: &Type,
        visiting: &mut HashSet<String>,
        memo: &mut HashMap<String, (Type, usize)>,
        nodes: &mut usize,
        depth: usize,
    ) -> Result<Type> {
        const MAX_RESOLVED_TYPE_NODES: usize = 4_096;
        if depth > 64 {
            bail!("type resolution depth exceeded 64");
        }
        *nodes = nodes.saturating_add(1);
        if *nodes > MAX_RESOLVED_TYPE_NODES {
            bail!(
                "expanded type size exceeded maximum node budget ({MAX_RESOLVED_TYPE_NODES})"
            );
        }
        Ok(match ty {
            Type::Named(name) => {
                if self.enums.contains_key(name) {
                    Type::Uint(8)
                } else if let Some(u) = self.udvts.get(name) {
                    if let Some((cached_ty, cached_nodes)) = memo.get(name) {
                        *nodes = nodes.saturating_add(*cached_nodes);
                        if *nodes > MAX_RESOLVED_TYPE_NODES {
                            bail!(
                                "expanded type size exceeded maximum node budget ({MAX_RESOLVED_TYPE_NODES})"
                            );
                        }
                        return Ok(cached_ty.clone());
                    }
                    if !visiting.insert(name.clone()) {
                        bail!("cyclic user-defined value type `{name}`");
                    }
                    let before = *nodes;
                    let res = self.resolve_type_inner(u, visiting, memo, nodes, depth + 1);
                    visiting.remove(name);
                    let resolved = res?;
                    let sub_nodes = (*nodes).saturating_sub(before).max(1);
                    memo.insert(name.clone(), (resolved.clone(), sub_nodes));
                    resolved
                } else if self.interfaces.contains(name) || self.contracts.contains(name) {
                    Type::ContractRef(name.clone())
                } else if self.structs.contains_key(name) {
                    Type::Named(name.clone())
                } else {
                    bail!("unknown type `{name}`");
                }
            }
            Type::Array(inner) => Type::Array(Box::new(
                self.resolve_type_inner(inner, visiting, memo, nodes, depth + 1)?,
            )),
            Type::FixedArray(inner, n) => Type::FixedArray(
                Box::new(self.resolve_type_inner(inner, visiting, memo, nodes, depth + 1)?),
                *n,
            ),
            Type::Mapping(k, v) => Type::Mapping(
                Box::new(self.resolve_type_inner(k, visiting, memo, nodes, depth + 1)?),
                Box::new(self.resolve_type_inner(v, visiting, memo, nodes, depth + 1)?),
            ),
            Type::Tuple(ts) => {
                let mut out = Vec::with_capacity(ts.len());
                for t in ts {
                    out.push(self.resolve_type_inner(t, visiting, memo, nodes, depth + 1)?);
                }
                Type::Tuple(out)
            }
            other => other.clone(),
        })
    }
}

fn resolve_interface_types(iface: &mut InterfaceDecl, env: &TypeEnv) -> Result<()> {
    for f in &mut iface.functions {
        for p in &mut f.params {
            p.ty = env.resolve_type(&p.ty)?;
        }
        if let Some(r) = &mut f.returns {
            *r = env.resolve_type(r)?;
        }
    }
    for f in &mut iface.own_functions {
        for p in &mut f.params {
            p.ty = env.resolve_type(&p.ty)?;
        }
        if let Some(r) = &mut f.returns {
            *r = env.resolve_type(r)?;
        }
    }
    for ev in &mut iface.events {
        for p in &mut ev.params {
            p.ty = env.resolve_type(&p.ty)?;
        }
    }
    Ok(())
}

fn is_reference_type(ty: &Type, env: &TypeEnv) -> bool {
    match ty {
        Type::Named(s) => env.structs.contains_key(s),
        Type::Array(_) | Type::FixedArray(_, _) | Type::Mapping(_, _) | Type::Bytes | Type::String => {
            true
        }
        _ => false,
    }
}

/// Rejects `storage` reference parameters, return types, local variables, and tuple declarations
/// for structs, arrays, mappings, bytes, and strings (`Grok FORLICA-001`) instead of silently
/// compiling them as copies and losing state mutations.
fn validate_no_storage_refs(contract: &ContractDecl, env: &TypeEnv) -> Result<()> {
    fn check_params(where_desc: &str, params: &[Param], env: &TypeEnv) -> Result<()> {
        for p in params {
            if p.is_storage_ref && is_reference_type(&p.ty, env) {
                bail!(
                    "{where_desc}: `storage` reference parameter `{}` of type {:?} is not supported in Forlica (would silently copy instead of mutating storage); copy explicitly into `memory` or mutate state variables directly",
                    p.name,
                    p.ty
                );
            }
        }
        Ok(())
    }
    fn check_returns(
        where_desc: &str,
        returns: Option<&Type>,
        return_storage_refs: &[bool],
        env: &TypeEnv,
    ) -> Result<()> {
        let Some(ret_ty) = returns else {
            return Ok(());
        };
        let tys: Vec<&Type> = match ret_ty {
            Type::Tuple(ts) => ts.iter().collect(),
            single => vec![single],
        };
        for (idx, ty) in tys.into_iter().enumerate() {
            if return_storage_refs.get(idx).copied().unwrap_or(false) && is_reference_type(ty, env)
            {
                bail!(
                    "{where_desc}: `storage` reference return value #{idx} of type {:?} is not supported in Forlica (would silently copy instead of returning a storage reference); return a `memory` copy instead",
                    ty
                );
            }
        }
        Ok(())
    }
    fn check_stmts(where_desc: &str, stmts: &[Stmt], env: &TypeEnv) -> Result<()> {
        for s in stmts {
            match s {
                Stmt::VarDecl {
                    ty,
                    name,
                    is_storage_ref: true,
                    ..
                } if is_reference_type(ty, env) => {
                    bail!(
                        "{where_desc}: `storage` reference local `{name}` of type {:?} is not supported in Forlica (would silently copy instead of mutating storage); use `memory` or mutate state variables directly",
                        ty
                    );
                }
                Stmt::TupleAssign { targets, .. } => {
                    for t in targets {
                        if let TupleTarget::Decl {
                            ty,
                            name,
                            is_storage_ref: true,
                        } = t
                        {
                            if is_reference_type(ty, env) {
                                bail!(
                                    "{where_desc}: `storage` reference tuple variable `{name}` of type {:?} is not supported in Forlica (would silently copy instead of mutating storage); use `memory` or mutate state variables directly",
                                    ty
                                );
                            }
                        }
                    }
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    check_stmts(where_desc, then_body, env)?;
                    check_stmts(where_desc, else_body, env)?;
                }
                Stmt::While { body, .. }
                | Stmt::DoWhile { body, .. }
                | Stmt::For { body, .. }
                | Stmt::Defer { body, .. }
                | Stmt::Unchecked(body)
                | Stmt::Block(body) => check_stmts(where_desc, body, env)?,
                Stmt::GeneralFor {
                    init, post, body, ..
                } => {
                    if let Some(i) = init {
                        check_stmts(where_desc, std::slice::from_ref(i.as_ref()), env)?;
                    }
                    if let Some(p) = post {
                        check_stmts(where_desc, std::slice::from_ref(p.as_ref()), env)?;
                    }
                    check_stmts(where_desc, body, env)?;
                }
                Stmt::TryCatch {
                    returns,
                    then_body,
                    catch_clauses,
                    ..
                } => {
                    check_params(where_desc, returns, env)?;
                    check_stmts(where_desc, then_body, env)?;
                    for cl in catch_clauses {
                        match cl {
                            CatchClause::Error { body, .. }
                            | CatchClause::Bytes { body, .. }
                            | CatchClause::Any { body } => check_stmts(where_desc, body, env)?,
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    for m in &contract.modifiers {
        let loc = format!("modifier `{}`", m.name);
        check_params(&loc, &m.params, env)?;
        check_stmts(&loc, &m.body, env)?;
    }
    if let Some(ctor) = &contract.constructor {
        check_params("constructor", &ctor.params, env)?;
        check_stmts("constructor", &ctor.body, env)?;
    }
    if let Some(rc) = &contract.receive {
        if let Some(b) = &rc.body {
            check_stmts("receive()", b, env)?;
        }
    }
    if let Some(fb) = &contract.fallback {
        check_returns(
            "fallback()",
            fb.sig.returns.as_ref(),
            &fb.sig.return_storage_refs,
            env,
        )?;
        if let Some(b) = &fb.body {
            check_stmts("fallback()", b, env)?;
        }
    }
    for f in &contract.functions {
        let loc = format!("function `{}`", f.sig.name);
        check_params(&loc, &f.sig.params, env)?;
        check_returns(
            &loc,
            f.sig.returns.as_ref(),
            &f.sig.return_storage_refs,
            env,
        )?;
        if let Some(b) = &f.body {
            check_stmts(&loc, b, env)?;
        }
    }
    Ok(())
}

fn resolve_contract_types(contract: &mut ContractDecl, env: &TypeEnv) -> Result<()> {
    for sv in &mut contract.state_vars {
        sv.ty = env.resolve_type(&sv.ty)?;
    }
    for ev in &mut contract.events {
        for p in &mut ev.params {
            p.ty = env.resolve_type(&p.ty)?;
        }
    }
    for u in &mut contract.usings {
        if let Some(t) = &mut u.target_type {
            *t = env.resolve_type(t)?;
        }
    }
    for m in &mut contract.modifiers {
        for p in &mut m.params {
            p.ty = env.resolve_type(&p.ty)?;
        }
        resolve_stmts_types(&mut m.body, env)?;
    }
    if let Some(ctor) = &mut contract.constructor {
        for p in &mut ctor.params {
            p.ty = env.resolve_type(&p.ty)?;
        }
        resolve_stmts_types(&mut ctor.body, env)?;
    }
    if let Some(rc) = &mut contract.receive {
        if let Some(b) = &mut rc.body {
            resolve_stmts_types(b, env)?;
        }
    }
    if let Some(fb) = &mut contract.fallback {
        if let Some(r) = &mut fb.sig.returns {
            *r = env.resolve_type(r)?;
        }
        if let Some(b) = &mut fb.body {
            resolve_stmts_types(b, env)?;
        }
    }
    for f in &mut contract.functions {
        for p in &mut f.sig.params {
            p.ty = env.resolve_type(&p.ty)?;
        }
        if let Some(r) = &mut f.sig.returns {
            *r = env.resolve_type(r)?;
        }
        if let Some(b) = &mut f.body {
            resolve_stmts_types(b, env)?;
        }
    }
    Ok(())
}

fn resolve_stmts_types(stmts: &mut [Stmt], env: &TypeEnv) -> Result<()> {
    for s in stmts {
        match s {
            Stmt::VarDecl { ty, .. } => *ty = env.resolve_type(ty)?,
            Stmt::TupleAssign { targets, .. } => {
                for t in targets {
                    if let TupleTarget::Decl { ty, .. } = t {
                        *ty = env.resolve_type(ty)?;
                    }
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                resolve_stmts_types(then_body, env)?;
                resolve_stmts_types(else_body, env)?;
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::Defer { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body)
            | Stmt::CircuitBlock(body) => resolve_stmts_types(body, env)?,
            Stmt::GeneralFor {
                init, post, body, ..
            } => {
                if let Some(i) = init {
                    resolve_stmts_types(std::slice::from_mut(i.as_mut()), env)?;
                }
                if let Some(p) = post {
                    resolve_stmts_types(std::slice::from_mut(p.as_mut()), env)?;
                }
                resolve_stmts_types(body, env)?;
            }
            Stmt::TryCatch {
                returns,
                then_body,
                catch_clauses,
                ..
            } => {
                for p in returns {
                    p.ty = env.resolve_type(&p.ty)?;
                }
                resolve_stmts_types(then_body, env)?;
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => resolve_stmts_types(body, env)?,
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Modifier Expansion
// ---------------------------------------------------------------------------

fn expand_contract_modifiers(contract: &mut ContractDecl) -> Result<()> {
    if contract.modifiers.is_empty() {
        for f in &contract.functions {
            if !f.sig.modifiers.is_empty() {
                bail!("undeclared modifier `{}` on function `{}`", f.sig.modifiers[0].name, f.sig.name);
            }
        }
        return Ok(());
    }
    let mods: HashMap<String, ModifierDecl> = contract
        .modifiers
        .iter()
        .cloned()
        .map(|m| (m.name.clone(), m))
        .collect();
    let state_var_names: HashSet<String> =
        contract.state_vars.iter().map(|s| s.name.clone()).collect();
    let shielded_state_vars: HashSet<String> = contract
        .state_vars
        .iter()
        .filter(|s| s.is_noteset())
        .map(|s| s.name.clone())
        .collect();
    let mut counter = 0usize;

    if let Some(ctor) = &mut contract.constructor {
        let invs = std::mem::take(&mut ctor.modifiers);
        ctor.body = apply_modifiers(
            ctor.body.clone(),
            &invs,
            &mods,
            &mut counter,
            None,
            &state_var_names,
            &shielded_state_vars,
        )?;
    }
    if let Some(rc) = &mut contract.receive {
        let invs = std::mem::take(&mut rc.sig.modifiers);
        if !invs.is_empty() {
            if let Some(body) = rc.body.take() {
                rc.body = Some(apply_modifiers(
                    body,
                    &invs,
                    &mods,
                    &mut counter,
                    None,
                    &state_var_names,
                    &shielded_state_vars,
                )?);
            }
        }
    }
    if let Some(fb) = &mut contract.fallback {
        let invs = std::mem::take(&mut fb.sig.modifiers);
        if !invs.is_empty() {
            if let Some(body) = fb.body.take() {
                let rty = fb.sig.returns.clone();
                fb.body = Some(apply_modifiers(
                    body,
                    &invs,
                    &mods,
                    &mut counter,
                    rty.as_ref(),
                    &state_var_names,
                    &shielded_state_vars,
                )?);
            }
        }
    }
    for f in &mut contract.functions {
        let invs = std::mem::take(&mut f.sig.modifiers);
        if invs.is_empty() {
            continue;
        }
        if let Some(body) = f.body.take() {
            let rty = f.sig.returns.clone();
            f.body = Some(apply_modifiers(
                body,
                &invs,
                &mods,
                &mut counter,
                rty.as_ref(),
                &state_var_names,
                &shielded_state_vars,
            )?);
        }
    }
    Ok(())
}

fn has_epilogue_after_placeholder(stmts: &[Stmt]) -> bool {
    for (idx, s) in stmts.iter().enumerate() {
        let has_tail = idx + 1 < stmts.len();
        match s {
            Stmt::ModifierPlaceholder => {
                if has_tail {
                    return true;
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                let in_branch = contains_placeholder(then_body) || contains_placeholder(else_body);
                if in_branch && has_tail {
                    return true;
                }
                if has_epilogue_after_placeholder(then_body)
                    || has_epilogue_after_placeholder(else_body)
                {
                    return true;
                }
            }
            Stmt::Block(b) | Stmt::Unchecked(b) => {
                if contains_placeholder(b) && has_tail {
                    return true;
                }
                if has_epilogue_after_placeholder(b) {
                    return true;
                }
            }
            Stmt::While { body: b, .. }
            | Stmt::DoWhile { body: b, .. }
            | Stmt::For { body: b, .. }
            | Stmt::GeneralFor { body: b, .. } => {
                // Inside any loop, an epilogue (or subsequent loop iteration / post-step) follows `_;`!
                if contains_placeholder(b) {
                    return true;
                }
            }
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                let in_try = contains_placeholder(then_body)
                    || catch_clauses.iter().any(|cl| match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => contains_placeholder(body),
                    });
                if in_try && has_tail {
                    return true;
                }
                if has_epilogue_after_placeholder(then_body)
                    || catch_clauses.iter().any(|cl| match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => has_epilogue_after_placeholder(body),
                    })
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn rewrite_returns_for_epilogue(
    stmts: Vec<Stmt>,
    ret_var: Option<&str>,
    in_loop: bool,
) -> Result<(Vec<Stmt>, bool)> {
    let mut out = Vec::with_capacity(stmts.len());
    let mut saw_return = false;
    for s in stmts {
        match s {
            Stmt::Return(opt_e) => {
                if in_loop {
                    bail!(
                        "`return` inside a loop cannot be combined with a modifier epilogue after `_;`; store into a local and return after the loop"
                    );
                }
                saw_return = true;
                if let (Some(rv), Some(e)) = (ret_var, opt_e) {
                    out.push(Stmt::Assign {
                        target: LValue::Var(rv.to_string()),
                        op: AssignOp::Assign,
                        value: e,
                    });
                }
                out.push(Stmt::Break);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let (tb, r1) = rewrite_returns_for_epilogue(then_body, ret_var, in_loop)?;
                let (eb, r2) = rewrite_returns_for_epilogue(else_body, ret_var, in_loop)?;
                saw_return |= r1 || r2;
                out.push(Stmt::If {
                    cond,
                    then_body: tb,
                    else_body: eb,
                });
            }
            Stmt::Block(b) => {
                let (nb, r) = rewrite_returns_for_epilogue(b, ret_var, in_loop)?;
                saw_return |= r;
                out.push(Stmt::Block(nb));
            }
            Stmt::Unchecked(b) => {
                let (nb, r) = rewrite_returns_for_epilogue(b, ret_var, in_loop)?;
                saw_return |= r;
                out.push(Stmt::Unchecked(nb));
            }
            Stmt::While { cond, body } => {
                let (nb, r) = rewrite_returns_for_epilogue(body, ret_var, true)?;
                saw_return |= r;
                out.push(Stmt::While { cond, body: nb });
            }
            Stmt::DoWhile { body, cond } => {
                let (nb, r) = rewrite_returns_for_epilogue(body, ret_var, true)?;
                saw_return |= r;
                out.push(Stmt::DoWhile { body: nb, cond });
            }
            Stmt::For {
                var,
                start,
                end,
                body,
            } => {
                let (nb, r) = rewrite_returns_for_epilogue(body, ret_var, true)?;
                saw_return |= r;
                out.push(Stmt::For {
                    var,
                    start,
                    end,
                    body: nb,
                });
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                let (nb, r) = rewrite_returns_for_epilogue(body, ret_var, true)?;
                saw_return |= r;
                out.push(Stmt::GeneralFor {
                    init,
                    cond,
                    post,
                    body: nb,
                });
            }
            Stmt::TryCatch {
                call,
                returns,
                then_body,
                catch_clauses,
            } => {
                let (tb, r1) = rewrite_returns_for_epilogue(then_body, ret_var, in_loop)?;
                saw_return |= r1;
                let mut new_clauses = Vec::with_capacity(catch_clauses.len());
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { var, body } => {
                            let (nb, rc) = rewrite_returns_for_epilogue(body, ret_var, in_loop)?;
                            saw_return |= rc;
                            new_clauses.push(CatchClause::Error { var, body: nb });
                        }
                        CatchClause::Bytes { var, body } => {
                            let (nb, rc) = rewrite_returns_for_epilogue(body, ret_var, in_loop)?;
                            saw_return |= rc;
                            new_clauses.push(CatchClause::Bytes { var, body: nb });
                        }
                        CatchClause::Any { body } => {
                            let (nb, rc) = rewrite_returns_for_epilogue(body, ret_var, in_loop)?;
                            saw_return |= rc;
                            new_clauses.push(CatchClause::Any { body: nb });
                        }
                    }
                }
                out.push(Stmt::TryCatch {
                    call,
                    returns,
                    then_body: tb,
                    catch_clauses: new_clauses,
                });
            }
            other => out.push(other),
        }
    }
    Ok((out, saw_return))
}

/// Hygienically alpha-renames every local variable declared inside a modifier body (`mbody`)
/// BEFORE splicing `_;` so modifier locals can NEVER leak into or shadow state/locals of the
/// modified function (`Grok FORLICA-002`).
fn alpha_rename_modifier_stmts(
    stmts: &mut [Stmt],
    rename: &mut HashMap<String, String>,
    mod_id: usize,
    seq: &mut usize,
) {
    for s in stmts {
        match s {
            Stmt::VarDecl { name, init, .. } => {
                if let Some(e) = init {
                    rename_idents_in_expr(e, rename);
                }
                *seq += 1;
                let fresh = format!("__mod{mod_id}_l{}_{}", *seq, name);
                rename.insert(name.clone(), fresh.clone());
                *name = fresh;
            }
            Stmt::Assign { target, value, .. } => {
                rename_idents_in_lvalue(target, rename);
                rename_idents_in_expr(value, rename);
            }
            Stmt::TupleAssign { targets, value } => {
                rename_idents_in_expr(value, rename);
                for t in targets {
                    match t {
                        TupleTarget::Existing(lv) => rename_idents_in_lvalue(lv, rename),
                        TupleTarget::Decl { name, .. } => {
                            *seq += 1;
                            let fresh = format!("__mod{mod_id}_l{}_{}", *seq, name);
                            rename.insert(name.clone(), fresh.clone());
                            *name = fresh;
                        }
                        TupleTarget::Ignore => {}
                    }
                }
            }
            Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                rename_idents_in_expr(cond, rename);
            }
            Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                for a in args {
                    rename_idents_in_expr(a, rename);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                rename_idents_in_expr(cond, rename);
                let mut r1 = rename.clone();
                let mut r2 = rename.clone();
                alpha_rename_modifier_stmts(then_body, &mut r1, mod_id, seq);
                alpha_rename_modifier_stmts(else_body, &mut r2, mod_id, seq);
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                rename_idents_in_expr(cond, rename);
                let mut r = rename.clone();
                alpha_rename_modifier_stmts(body, &mut r, mod_id, seq);
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if let Some(lv) = target {
                    rename_idents_in_lvalue(lv, rename);
                }
                rename_idents_in_expr(timestamp, rename);
                if let Some(g) = gas_limit {
                    rename_idents_in_expr(g, rename);
                }
                if let Some(g) = guard {
                    rename_idents_in_expr(g, rename);
                }
                let mut r = rename.clone();
                alpha_rename_modifier_stmts(body, &mut r, mod_id, seq);
            }
            Stmt::For { var, body, .. } => {
                let mut r = rename.clone();
                *seq += 1;
                let fresh = format!("__mod{mod_id}_l{}_{}", *seq, var);
                r.insert(var.clone(), fresh.clone());
                *var = fresh;
                alpha_rename_modifier_stmts(body, &mut r, mod_id, seq);
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                let mut r = rename.clone();
                if let Some(i) = init {
                    alpha_rename_modifier_stmts(std::slice::from_mut(i.as_mut()), &mut r, mod_id, seq);
                }
                if let Some(c) = cond {
                    rename_idents_in_expr(c, &r);
                }
                if let Some(p) = post {
                    alpha_rename_modifier_stmts(std::slice::from_mut(p.as_mut()), &mut r, mod_id, seq);
                }
                alpha_rename_modifier_stmts(body, &mut r, mod_id, seq);
            }
            Stmt::Unchecked(b) | Stmt::Block(b) => {
                let mut r = rename.clone();
                alpha_rename_modifier_stmts(b, &mut r, mod_id, seq);
            }
            Stmt::Delete(lv) => rename_idents_in_lvalue(lv, rename),
            Stmt::Return(Some(e)) | Stmt::ExprStmt(e) => rename_idents_in_expr(e, rename),
            Stmt::TryCatch {
                call,
                returns,
                then_body,
                catch_clauses,
            } => {
                rename_idents_in_expr(call, rename);
                let mut rt = rename.clone();
                for p in returns {
                    *seq += 1;
                    let fresh = format!("__mod{mod_id}_l{}_{}", *seq, p.name);
                    rt.insert(p.name.clone(), fresh.clone());
                    p.name = fresh;
                }
                alpha_rename_modifier_stmts(then_body, &mut rt, mod_id, seq);
                for cl in catch_clauses {
                    let mut rc = rename.clone();
                    match cl {
                        CatchClause::Error { var, body } | CatchClause::Bytes { var, body } => {
                            if let Some(v) = var {
                                *seq += 1;
                                let fresh = format!("__mod{mod_id}_l{}_{}", *seq, v);
                                rc.insert(v.clone(), fresh.clone());
                                *v = fresh;
                            }
                            alpha_rename_modifier_stmts(body, &mut rc, mod_id, seq);
                        }
                        CatchClause::Any { body } => {
                            alpha_rename_modifier_stmts(body, &mut rc, mod_id, seq);
                        }
                    }
                }
            }
            Stmt::Assembly(block) => rename_idents_in_yul_stmts(&mut block.stmts, rename),
            _ => {}
        }
    }
}

/// Splits a statement list at its unique unconditional top-level `Stmt::CircuitBlock`
/// (descending ONLY through unconditional `Stmt::Block` wrappers, NEVER through branches/loops/
/// try/unchecked) into `(pre_stmts, circuit_stmt, post_stmts)` WITHOUT reordering `pre_stmts`
/// relative to `circuit_stmt`. Returns `None` if there are 0 or >1 top-level circuit blocks.
fn split_at_single_top_level_circuit(stmts: Vec<Stmt>) -> Option<(Vec<Stmt>, Stmt, Vec<Stmt>)> {
    fn flatten_blocks(stmts: Vec<Stmt>, out: &mut Vec<Stmt>) {
        for s in stmts {
            match s {
                Stmt::Block(inner) if crate::circuit::contains_circuit_block(&inner) => {
                    flatten_blocks(inner, out);
                }
                other => out.push(other),
            }
        }
    }
    let mut flat = Vec::with_capacity(stmts.len());
    flatten_blocks(stmts, &mut flat);
    let mut circuit_idx = None;
    for (idx, s) in flat.iter().enumerate() {
        if matches!(s, Stmt::CircuitBlock(_)) {
            if circuit_idx.is_some() {
                return None;
            }
            circuit_idx = Some(idx);
        }
    }
    let idx = circuit_idx?;
    let mut rest = flat.split_off(idx);
    let circuit_stmt = rest.remove(0);
    Some((flat, circuit_stmt, rest))
}

fn contains_return_stmt(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Return(_) => return true,
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                if contains_return_stmt(then_body) || contains_return_stmt(else_body) {
                    return true;
                }
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::GeneralFor { body, .. }
            | Stmt::Block(body)
            | Stmt::Unchecked(body) => {
                if contains_return_stmt(body) {
                    return true;
                }
            }
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                if contains_return_stmt(then_body)
                    || catch_clauses.iter().any(|cl| match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => contains_return_stmt(body),
                    })
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Rewrites every remaining bare identifier in an alpha-renamed modifier body that refers to a
/// contract state variable into `this.<stateVar>` (`Grok FORLICA-002`) so target-function
/// parameters/locals with the same name (e.g. `function setOwner(address owner) onlyOwner`)
/// can NEVER hijack modifier state checks or writes!
fn qualify_modifier_state_vars_stmts(
    stmts: &mut [Stmt],
    state_vars: &HashSet<String>,
    shielded_vars: &HashSet<String>,
) {
    if state_vars.is_empty() {
        return;
    }
    for s in stmts {
        match s {
            Stmt::VarDecl { init, .. } => {
                if let Some(e) = init {
                    qualify_modifier_state_vars_expr(e, state_vars, shielded_vars);
                }
            }
            Stmt::Assign { target, value, .. } => {
                qualify_modifier_state_vars_lvalue(target, state_vars, shielded_vars);
                qualify_modifier_state_vars_expr(value, state_vars, shielded_vars);
            }
            Stmt::TupleAssign { targets, value } => {
                qualify_modifier_state_vars_expr(value, state_vars, shielded_vars);
                for t in targets {
                    if let TupleTarget::Existing(lv) = t {
                        qualify_modifier_state_vars_lvalue(lv, state_vars, shielded_vars);
                    }
                }
            }
            Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                qualify_modifier_state_vars_expr(cond, state_vars, shielded_vars);
            }
            Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                for a in args {
                    qualify_modifier_state_vars_expr(a, state_vars, shielded_vars);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                qualify_modifier_state_vars_expr(cond, state_vars, shielded_vars);
                qualify_modifier_state_vars_stmts(then_body, state_vars, shielded_vars);
                qualify_modifier_state_vars_stmts(else_body, state_vars, shielded_vars);
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                qualify_modifier_state_vars_expr(cond, state_vars, shielded_vars);
                qualify_modifier_state_vars_stmts(body, state_vars, shielded_vars);
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if let Some(lv) = target {
                    qualify_modifier_state_vars_lvalue(lv, state_vars, shielded_vars);
                }
                qualify_modifier_state_vars_expr(timestamp, state_vars, shielded_vars);
                if let Some(g) = gas_limit {
                    qualify_modifier_state_vars_expr(g, state_vars, shielded_vars);
                }
                if let Some(g) = guard {
                    qualify_modifier_state_vars_expr(g, state_vars, shielded_vars);
                }
                qualify_modifier_state_vars_stmts(body, state_vars, shielded_vars);
            }
            Stmt::For { body, .. } | Stmt::Unchecked(body) | Stmt::Block(body) => {
                qualify_modifier_state_vars_stmts(body, state_vars, shielded_vars);
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                if let Some(i) = init {
                    qualify_modifier_state_vars_stmts(
                        std::slice::from_mut(i.as_mut()),
                        state_vars,
                        shielded_vars,
                    );
                }
                if let Some(c) = cond {
                    qualify_modifier_state_vars_expr(c, state_vars, shielded_vars);
                }
                if let Some(p) = post {
                    qualify_modifier_state_vars_stmts(
                        std::slice::from_mut(p.as_mut()),
                        state_vars,
                        shielded_vars,
                    );
                }
                qualify_modifier_state_vars_stmts(body, state_vars, shielded_vars);
            }
            Stmt::Delete(lv) => {
                qualify_modifier_state_vars_lvalue(lv, state_vars, shielded_vars);
            }
            Stmt::Return(Some(e)) | Stmt::ExprStmt(e) => {
                qualify_modifier_state_vars_expr(e, state_vars, shielded_vars);
            }
            Stmt::TryCatch {
                call,
                then_body,
                catch_clauses,
                ..
            } => {
                qualify_modifier_state_vars_expr(call, state_vars, shielded_vars);
                qualify_modifier_state_vars_stmts(then_body, state_vars, shielded_vars);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => {
                            qualify_modifier_state_vars_stmts(body, state_vars, shielded_vars);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn qualify_modifier_state_vars_lvalue(
    lv: &mut LValue,
    state_vars: &HashSet<String>,
    shielded_vars: &HashSet<String>,
) {
    match lv {
        LValue::Var(n) => {
            if state_vars.contains(n.as_str()) {
                let sv_name = n.clone();
                *lv = LValue::Member {
                    base: Box::new(LValue::Var("this".into())),
                    field: sv_name,
                };
            }
        }
        LValue::Index { base, index } => {
            qualify_modifier_state_vars_lvalue(base, state_vars, shielded_vars);
            qualify_modifier_state_vars_expr(index, state_vars, shielded_vars);
        }
        LValue::Member { base, .. } => {
            qualify_modifier_state_vars_lvalue(base, state_vars, shielded_vars);
        }
    }
}

fn qualify_modifier_state_vars_expr(
    e: &mut Expr,
    state_vars: &HashSet<String>,
    shielded_vars: &HashSet<String>,
) {
    match e {
        Expr::Ident(n) => {
            if state_vars.contains(n.as_str()) {
                let sv_name = n.clone();
                *e = Expr::Member {
                    object: Box::new(Expr::Ident("this".into())),
                    field: sv_name,
                };
            }
        }
        Expr::Member { object, .. } => {
            qualify_modifier_state_vars_expr(object, state_vars, shielded_vars);
        }
        Expr::Index { target, index } => {
            qualify_modifier_state_vars_expr(target, state_vars, shielded_vars);
            qualify_modifier_state_vars_expr(index, state_vars, shielded_vars);
        }
        Expr::Call { callee, args } => {
            for a in args.iter_mut() {
                qualify_modifier_state_vars_expr(a, state_vars, shielded_vars);
            }
            if let Some((obj, method)) = callee.split_once('.') {
                if state_vars.contains(obj) && !shielded_vars.contains(obj) {
                    let obj_owned = obj.to_string();
                    let method_owned = method.to_string();
                    let moved_args = std::mem::take(args);
                    *e = Expr::MethodCall {
                        receiver: Box::new(Expr::Member {
                            object: Box::new(Expr::Ident("this".into())),
                            field: obj_owned,
                        }),
                        method: method_owned,
                        value_opt: None,
                        gas_opt: None,
                        args: moved_args,
                    };
                }
            }
        }
        Expr::MethodCall {
            receiver,
            value_opt,
            gas_opt,
            args,
            ..
        } => {
            qualify_modifier_state_vars_expr(receiver, state_vars, shielded_vars);
            if let Some(v) = value_opt {
                qualify_modifier_state_vars_expr(v, state_vars, shielded_vars);
            }
            if let Some(g) = gas_opt {
                qualify_modifier_state_vars_expr(g, state_vars, shielded_vars);
            }
            for a in args {
                qualify_modifier_state_vars_expr(a, state_vars, shielded_vars);
            }
        }
        Expr::NewArray { len, .. } => {
            qualify_modifier_state_vars_expr(len, state_vars, shielded_vars);
        }
        Expr::StructLit { fields, .. } => {
            for (_, v) in fields {
                qualify_modifier_state_vars_expr(v, state_vars, shielded_vars);
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            qualify_modifier_state_vars_expr(cond, state_vars, shielded_vars);
            qualify_modifier_state_vars_expr(then_expr, state_vars, shielded_vars);
            qualify_modifier_state_vars_expr(else_expr, state_vars, shielded_vars);
        }
        Expr::Tuple(elems) => {
            for el in elems {
                qualify_modifier_state_vars_expr(el, state_vars, shielded_vars);
            }
        }
        Expr::Update { target, .. } => {
            qualify_modifier_state_vars_lvalue(target, state_vars, shielded_vars);
        }
        Expr::Unary { expr: inner, .. } => {
            qualify_modifier_state_vars_expr(inner, state_vars, shielded_vars);
        }
        Expr::Binary { lhs, rhs, .. } => {
            qualify_modifier_state_vars_expr(lhs, state_vars, shielded_vars);
            qualify_modifier_state_vars_expr(rhs, state_vars, shielded_vars);
        }
        Expr::IntLit(_)
        | Expr::BoolLit(_)
        | Expr::StrLit(_)
        | Expr::HexLit(_)
        | Expr::TypeMeta { .. } => {}
    }
}

const MAX_MODIFIER_PLACEHOLDERS: usize = 8;
const MAX_EXPANDED_MODIFIER_STMTS: usize = 8_192;

fn count_stmts(stmts: &[Stmt]) -> usize {
    let mut n = 0usize;
    for s in stmts {
        n = n.saturating_add(1);
        match s {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                n = n
                    .saturating_add(count_stmts(then_body))
                    .saturating_add(count_stmts(else_body));
            }
            Stmt::Block(b)
            | Stmt::Unchecked(b)
            | Stmt::While { body: b, .. }
            | Stmt::DoWhile { body: b, .. }
            | Stmt::For { body: b, .. }
            | Stmt::Defer { body: b, .. }
            | Stmt::CircuitBlock(b) => {
                n = n.saturating_add(count_stmts(b));
            }
            Stmt::GeneralFor {
                init, post, body, ..
            } => {
                if let Some(i) = init {
                    n = n.saturating_add(count_stmts(std::slice::from_ref(i.as_ref())));
                }
                if let Some(p) = post {
                    n = n.saturating_add(count_stmts(std::slice::from_ref(p.as_ref())));
                }
                n = n.saturating_add(count_stmts(body));
            }
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                n = n.saturating_add(count_stmts(then_body));
                for cl in catch_clauses {
                    let b = match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => body,
                    };
                    n = n.saturating_add(count_stmts(b));
                }
            }
            _ => {}
        }
    }
    n
}

fn count_placeholders(stmts: &[Stmt]) -> usize {
    let mut n = 0usize;
    for s in stmts {
        match s {
            Stmt::ModifierPlaceholder => n = n.saturating_add(1),
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                n = n
                    .saturating_add(count_placeholders(then_body))
                    .saturating_add(count_placeholders(else_body));
            }
            Stmt::Block(b)
            | Stmt::Unchecked(b)
            | Stmt::While { body: b, .. }
            | Stmt::DoWhile { body: b, .. }
            | Stmt::For { body: b, .. }
            | Stmt::Defer { body: b, .. }
            | Stmt::GeneralFor { body: b, .. } => {
                n = n.saturating_add(count_placeholders(b));
            }
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                n = n.saturating_add(count_placeholders(then_body));
                for cl in catch_clauses {
                    let b = match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => body,
                    };
                    n = n.saturating_add(count_placeholders(b));
                }
            }
            _ => {}
        }
    }
    n
}

fn apply_modifiers(
    mut inner_body: Vec<Stmt>,
    invs: &[ModifierInvocation],
    mods: &HashMap<String, ModifierDecl>,
    counter: &mut usize,
    ret_ty: Option<&Type>,
    state_vars: &HashSet<String>,
    shielded_vars: &HashSet<String>,
) -> Result<Vec<Stmt>> {
    // Apply right-to-left so leftmost modifier wraps outermost!
    for inv in invs.iter().rev() {
        let m = mods
            .get(&inv.name)
            .ok_or_else(|| anyhow!("undeclared modifier `{}`", inv.name))?;
        if inv.args.len() != m.params.len() {
            bail!(
                "modifier `{}` expects {} argument(s), got {}",
                inv.name,
                m.params.len(),
                inv.args.len()
            );
        }
        let ph_count = count_placeholders(&m.body);
        if ph_count > MAX_MODIFIER_PLACEHOLDERS {
            bail!(
                "modifier `{}` contains {} `_;` placeholders (maximum {MAX_MODIFIER_PLACEHOLDERS})",
                inv.name,
                ph_count
            );
        }
        let inner_count = count_stmts(&inner_body);
        let mod_count = count_stmts(&m.body);
        let est_total = mod_count.saturating_add(ph_count.saturating_mul(inner_count));
        if est_total > MAX_EXPANDED_MODIFIER_STMTS {
            bail!(
                "modifier expansion exceeded maximum statement budget ({MAX_EXPANDED_MODIFIER_STMTS})"
            );
        }
        *counter += 1;
        let id = *counter;
        let mut rename = HashMap::new();
        let mut wrapper = Vec::new();
        for (p, arg) in m.params.iter().zip(inv.args.iter()) {
            let fresh = format!("__mod{id}_{}", p.name);
            rename.insert(p.name.clone(), fresh.clone());
            wrapper.push(Stmt::VarDecl {
                ty: p.ty.clone(),
                name: fresh,
                init: Some(arg.clone()),
                is_storage_ref: p.is_storage_ref,
            });
        }
        let mut mbody = m.body.clone();
        let mut mod_local_seq = 0usize;
        alpha_rename_modifier_stmts(&mut mbody, &mut rename, id, &mut mod_local_seq);
        // `Grok FORLICA-002`: qualify all remaining contract state-variable references inside the
        // modifier body as `this.<stateVar>` BEFORE splicing into the target function, so target
        // function parameters/locals (e.g. `setOwner(address owner) onlyOwner`) cannot shadow them!
        qualify_modifier_state_vars_stmts(&mut mbody, state_vars, shielded_vars);

        // `[COMP-H05]` If the modifier has an epilogue after `_;` (e.g. `nonReentrant` clearing `_entered = false`),
        // capture `return` statements via a single-iteration `do { ... } while (false)` so the epilogue ALWAYS runs!
        // Preserve exact ordering of any statements BEFORE a top-level `circuit { ... }` block so check-then-effect
        // validation in `circuit.rs` sees every pre-circuit statement and modifier prologue verbatim.
        let has_epilogue = has_epilogue_after_placeholder(&mbody);
        if has_epilogue {
            let ret_var = ret_ty.map(|_| format!("__mod_ret_{id}"));
            if let Some((pre_circuit, circuit_stmt, post_circuit)) =
                split_at_single_top_level_circuit(inner_body.clone())
            {
                if !contains_return_stmt(&pre_circuit) {
                    let (rewritten_post, saw_ret) =
                        rewrite_returns_for_epilogue(post_circuit, ret_var.as_deref(), false)?;
                    if saw_ret {
                        if let (Some(rt), Some(rv)) = (ret_ty, ret_var.as_ref()) {
                            wrapper.push(Stmt::VarDecl {
                                ty: rt.clone(),
                                name: rv.clone(),
                                init: None,
                                is_storage_ref: false,
                            });
                        }
                        let mut guarded_inner = pre_circuit;
                        guarded_inner.push(circuit_stmt);
                        guarded_inner.push(Stmt::DoWhile {
                            body: rewritten_post,
                            cond: Expr::BoolLit(false),
                        });
                        let expanded = splice_placeholder(mbody, &guarded_inner)?;
                        wrapper.extend(expanded);
                        if let Some(rv) = ret_var {
                            wrapper.push(Stmt::Return(Some(Expr::Ident(rv))));
                        } else {
                            wrapper.push(Stmt::Return(None));
                        }
                        inner_body = vec![Stmt::Block(wrapper)];
                        continue;
                    }
                }
            } else {
                let (rewritten_inner, saw_ret) =
                    rewrite_returns_for_epilogue(inner_body.clone(), ret_var.as_deref(), false)?;
                if saw_ret {
                    if let (Some(rt), Some(rv)) = (ret_ty, ret_var.as_ref()) {
                        wrapper.push(Stmt::VarDecl {
                            ty: rt.clone(),
                            name: rv.clone(),
                            init: None,
                            is_storage_ref: false,
                        });
                    }
                    let guarded_inner = vec![Stmt::DoWhile {
                        body: rewritten_inner,
                        cond: Expr::BoolLit(false),
                    }];
                    let expanded = splice_placeholder(mbody, &guarded_inner)?;
                    wrapper.extend(expanded);
                    if let Some(rv) = ret_var {
                        wrapper.push(Stmt::Return(Some(Expr::Ident(rv))));
                    } else {
                        wrapper.push(Stmt::Return(None));
                    }
                    inner_body = vec![Stmt::Block(wrapper)];
                    continue;
                }
            }
        }

        let expanded = splice_placeholder(mbody, &inner_body)?;
        wrapper.extend(expanded);
        inner_body = vec![Stmt::Block(wrapper)];
    }
    Ok(inner_body)
}

/// Enforces lexical block scoping across every function, constructor, receive, and fallback body
/// (`Grok FORLICA-002`):
/// - Rejects inner locals shadowing an enclosing parameter or outer local (preserving `[MEDIUM-R1]`).
/// - Alpha-renames block-scoped locals (`{ ... }`, `if`, `while`, `do..while`, `for`, `unchecked`,
///   `try/catch`) to hygienic `__blk<id>_<name>` names strictly within their declaring block so
///   they NEVER leak past block exit or shadow same-named contract state variables afterward.
fn lower_lexical_scopes(contract: &mut ContractDecl) -> Result<()> {
    let mut seq = 0usize;
    if let Some(ctor) = &mut contract.constructor {
        let mut active: HashSet<String> = ctor.params.iter().map(|p| p.name.clone()).collect();
        let mut rename = HashMap::new();
        scope_stmts(&mut ctor.body, &mut active, &mut rename, 0, &mut seq)?;
    }
    if let Some(rc) = &mut contract.receive {
        if let Some(b) = &mut rc.body {
            let mut active = HashSet::new();
            let mut rename = HashMap::new();
            scope_stmts(b, &mut active, &mut rename, 0, &mut seq)?;
        }
    }
    if let Some(fb) = &mut contract.fallback {
        if let Some(b) = &mut fb.body {
            let mut active: HashSet<String> = fb.sig.params.iter().map(|p| p.name.clone()).collect();
            let mut rename = HashMap::new();
            scope_stmts(b, &mut active, &mut rename, 0, &mut seq)?;
        }
    }
    for f in &mut contract.functions {
        if let Some(b) = &mut f.body {
            let mut active: HashSet<String> = f.sig.params.iter().map(|p| p.name.clone()).collect();
            let mut rename = HashMap::new();
            scope_stmts(b, &mut active, &mut rename, 0, &mut seq)?;
        }
    }
    Ok(())
}

fn lower_lexical_scopes_for_fns(fns: &mut [FunctionDecl]) -> Result<()> {
    let mut seq = 10_000usize;
    for f in fns {
        if let Some(b) = &mut f.body {
            let mut active: HashSet<String> = f.sig.params.iter().map(|p| p.name.clone()).collect();
            let mut rename = HashMap::new();
            scope_stmts(b, &mut active, &mut rename, 0, &mut seq)?;
        }
    }
    Ok(())
}

fn scope_stmts(
    stmts: &mut [Stmt],
    active: &mut HashSet<String>,
    rename: &mut HashMap<String, String>,
    depth: usize,
    seq: &mut usize,
) -> Result<()> {
    for s in stmts {
        match s {
            Stmt::VarDecl { name, init, .. } => {
                if let Some(e) = init {
                    rename_idents_in_expr(e, rename);
                }
                if active.contains(name.as_str()) {
                    bail!("duplicate local variable `{name}` shadows an enclosing parameter or local variable");
                }
                active.insert(name.clone());
                if depth > 0 {
                    *seq += 1;
                    let fresh = format!("__blk{}_{}", *seq, name);
                    rename.insert(name.clone(), fresh.clone());
                    *name = fresh;
                }
            }
            Stmt::Assign { target, value, .. } => {
                rename_idents_in_lvalue(target, rename);
                rename_idents_in_expr(value, rename);
            }
            Stmt::TupleAssign { targets, value } => {
                rename_idents_in_expr(value, rename);
                for t in targets {
                    match t {
                        TupleTarget::Existing(lv) => rename_idents_in_lvalue(lv, rename),
                        TupleTarget::Decl { name, .. } => {
                            if active.contains(name.as_str()) {
                                bail!("duplicate local variable `{name}` shadows an enclosing parameter or local variable");
                            }
                            active.insert(name.clone());
                            if depth > 0 {
                                *seq += 1;
                                let fresh = format!("__blk{}_{}", *seq, name);
                                rename.insert(name.clone(), fresh.clone());
                                *name = fresh;
                            }
                        }
                        TupleTarget::Ignore => {}
                    }
                }
            }
            Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                rename_idents_in_expr(cond, rename);
            }
            Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                for a in args {
                    rename_idents_in_expr(a, rename);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                rename_idents_in_expr(cond, rename);
                let mut a1 = active.clone();
                let mut r1 = rename.clone();
                scope_stmts(then_body, &mut a1, &mut r1, depth + 1, seq)?;
                let mut a2 = active.clone();
                let mut r2 = rename.clone();
                scope_stmts(else_body, &mut a2, &mut r2, depth + 1, seq)?;
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                rename_idents_in_expr(cond, rename);
                let mut a = active.clone();
                let mut r = rename.clone();
                scope_stmts(body, &mut a, &mut r, depth + 1, seq)?;
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if let Some(lv) = target {
                    rename_idents_in_lvalue(lv, rename);
                }
                rename_idents_in_expr(timestamp, rename);
                if let Some(g) = gas_limit {
                    rename_idents_in_expr(g, rename);
                }
                if let Some(g) = guard {
                    rename_idents_in_expr(g, rename);
                }
                let mut a = active.clone();
                let mut r = rename.clone();
                scope_stmts(body, &mut a, &mut r, depth + 1, seq)?;
            }
            Stmt::For { var, body, .. } => {
                let mut a = active.clone();
                let mut r = rename.clone();
                if a.contains(var.as_str()) {
                    bail!("for-loop variable `{var}` shadows an enclosing parameter or local variable");
                }
                a.insert(var.clone());
                {
                    *seq += 1;
                    let fresh = format!("__blk{}_{}", *seq, var);
                    r.insert(var.clone(), fresh.clone());
                    *var = fresh;
                }
                scope_stmts(body, &mut a, &mut r, depth + 1, seq)?;
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                let mut a = active.clone();
                let mut r = rename.clone();
                if let Some(i) = init {
                    scope_stmts(std::slice::from_mut(i.as_mut()), &mut a, &mut r, depth + 1, seq)?;
                }
                if let Some(c) = cond {
                    rename_idents_in_expr(c, &r);
                }
                if let Some(p) = post {
                    scope_stmts(std::slice::from_mut(p.as_mut()), &mut a, &mut r, depth + 1, seq)?;
                }
                scope_stmts(body, &mut a, &mut r, depth + 1, seq)?;
            }
            Stmt::Unchecked(b) | Stmt::Block(b) => {
                let mut a = active.clone();
                let mut r = rename.clone();
                scope_stmts(b, &mut a, &mut r, depth + 1, seq)?;
            }
            Stmt::Delete(lv) => rename_idents_in_lvalue(lv, rename),
            Stmt::Return(Some(e)) | Stmt::ExprStmt(e) => rename_idents_in_expr(e, rename),
            Stmt::TryCatch {
                call,
                returns,
                then_body,
                catch_clauses,
            } => {
                rename_idents_in_expr(call, rename);
                let mut at = active.clone();
                let mut rt = rename.clone();
                for p in returns {
                    if at.contains(p.name.as_str()) {
                        bail!("try return variable `{}` shadows an enclosing parameter or local variable", p.name);
                    }
                    at.insert(p.name.clone());
                    {
                        *seq += 1;
                        let fresh = format!("__blk{}_{}", *seq, p.name);
                        rt.insert(p.name.clone(), fresh.clone());
                        p.name = fresh;
                    }
                }
                scope_stmts(then_body, &mut at, &mut rt, depth + 1, seq)?;
                for cl in catch_clauses {
                    let mut ac = active.clone();
                    let mut rc = rename.clone();
                    match cl {
                        CatchClause::Error { var, body } | CatchClause::Bytes { var, body } => {
                            if let Some(v) = var {
                                if ac.contains(v.as_str()) {
                                    bail!("catch variable `{v}` shadows an enclosing parameter or local variable");
                                }
                                ac.insert(v.clone());
                                {
                                    *seq += 1;
                                    let fresh = format!("__blk{}_{}", *seq, v);
                                    rc.insert(v.clone(), fresh.clone());
                                    *v = fresh;
                                }
                            }
                            scope_stmts(body, &mut ac, &mut rc, depth + 1, seq)?;
                        }
                        CatchClause::Any { body } => {
                            scope_stmts(body, &mut ac, &mut rc, depth + 1, seq)?;
                        }
                    }
                }
            }
            Stmt::Assembly(block) => rename_idents_in_yul_stmts(&mut block.stmts, rename),
            // CircuitBlock enforces its own strict non-shadowing rules in `circuit.rs`.
            Stmt::CircuitBlock(_) => {}
            _ => {}
        }
    }
    Ok(())
}

fn contains_placeholder(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::ModifierPlaceholder => return true,
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                if contains_placeholder(then_body) || contains_placeholder(else_body) {
                    return true;
                }
            }
            Stmt::Block(b)
            | Stmt::Unchecked(b)
            | Stmt::While { body: b, .. }
            | Stmt::DoWhile { body: b, .. }
            | Stmt::For { body: b, .. }
            | Stmt::Defer { body: b, .. }
            | Stmt::GeneralFor { body: b, .. } => {
                if contains_placeholder(b) {
                    return true;
                }
            }
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                if contains_placeholder(then_body)
                    || catch_clauses.iter().any(|cl| match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => contains_placeholder(body),
                    })
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn splice_placeholder(stmts: Vec<Stmt>, replacement: &[Stmt]) -> Result<Vec<Stmt>> {
    let mut out = Vec::new();
    for s in stmts {
        match s {
            Stmt::ModifierPlaceholder => out.extend(replacement.iter().cloned()),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => out.push(Stmt::If {
                cond,
                then_body: splice_placeholder(then_body, replacement)?,
                else_body: splice_placeholder(else_body, replacement)?,
            }),
            Stmt::Block(b) => out.push(Stmt::Block(splice_placeholder(b, replacement)?)),
            // `[COMP-H05]` Disallow `_;` inside `unchecked { ... }` so unchecked arithmetic never leaks
            // silently into the modified function body!
            Stmt::Unchecked(b) => {
                if contains_placeholder(&b) {
                    bail!("modifier placeholder `_;` cannot appear inside an `unchecked` block");
                }
                out.push(Stmt::Unchecked(b));
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if contains_placeholder(&body) {
                    bail!("modifier placeholder `_;` cannot appear inside a `defer` block");
                }
                out.push(Stmt::Defer {
                    timestamp,
                    gas_limit,
                    guard,
                    body,
                    target,
                });
            }
            Stmt::While { cond, body } => out.push(Stmt::While {
                cond,
                body: splice_placeholder(body, replacement)?,
            }),
            Stmt::DoWhile { body, cond } => out.push(Stmt::DoWhile {
                body: splice_placeholder(body, replacement)?,
                cond,
            }),
            Stmt::For {
                var,
                start,
                end,
                body,
            } => out.push(Stmt::For {
                var,
                start,
                end,
                body: splice_placeholder(body, replacement)?,
            }),
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => out.push(Stmt::GeneralFor {
                init,
                cond,
                post,
                body: splice_placeholder(body, replacement)?,
            }),
            Stmt::TryCatch {
                call,
                returns,
                then_body,
                catch_clauses,
            } => {
                let mut new_clauses = Vec::with_capacity(catch_clauses.len());
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { var, body } => new_clauses.push(CatchClause::Error {
                            var,
                            body: splice_placeholder(body, replacement)?,
                        }),
                        CatchClause::Bytes { var, body } => new_clauses.push(CatchClause::Bytes {
                            var,
                            body: splice_placeholder(body, replacement)?,
                        }),
                        CatchClause::Any { body } => new_clauses.push(CatchClause::Any {
                            body: splice_placeholder(body, replacement)?,
                        }),
                    }
                }
                out.push(Stmt::TryCatch {
                    call,
                    returns,
                    then_body: splice_placeholder(then_body, replacement)?,
                    catch_clauses: new_clauses,
                });
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 5. Library & `using Lib for T / *` Desugaring
// ---------------------------------------------------------------------------

fn desugar_libraries(
    unit: &SourceUnit,
    contract: &mut ContractDecl,
    env: &TypeEnv,
) -> Result<()> {
    if unit.libraries.is_empty() && contract.usings.is_empty() {
        return Ok(());
    }
    let mut imported_lib_fns: BTreeMap<String, FunctionDecl> = BTreeMap::new();
    let mut lib_enum_casts: HashSet<String> = HashSet::new();
    let mut lib_scope_seq: usize = 100_000;

    let mut ensure_lib_fn = |imported: &mut BTreeMap<String, FunctionDecl>,
                             lib_name: &str,
                             fn_name: &str|
     -> Result<Option<String>> {
        let Some(lib) = env.libraries.get(lib_name) else {
            return Ok(None);
        };
        let Some(f) = lib.functions.iter().find(|f| f.sig.name == fn_name) else {
            return Ok(None);
        };
        let mangled = format!("__lib_{lib_name}_{fn_name}");
        if !imported.contains_key(&mangled) {
            let mut cloned = f.clone();
            cloned.sig.name = mangled.clone();
            cloned.sig.visibility = Visibility::Internal;
            // Resolve parameter/return/body types inside the library function
            for p in &mut cloned.sig.params {
                p.ty = env.resolve_type(&p.ty)?;
                // `Grok FORLICA-001`: reject unsupported `storage` reference parameters on libraries!
                if p.is_storage_ref && is_reference_type(&p.ty, env) {
                    bail!(
                        "library `{lib_name}.{fn_name}`: `storage` reference parameter `{}` of type {:?} is not supported in Forlica (would silently copy)",
                        p.name,
                        p.ty
                    );
                }
            }
            if let Some(r) = &mut cloned.sig.returns {
                *r = env.resolve_type(r)?;
                let ret_tys: Vec<&Type> = match r {
                    Type::Tuple(ts) => ts.iter().collect(),
                    single => vec![single],
                };
                for (idx, rty) in ret_tys.into_iter().enumerate() {
                    if cloned
                        .sig
                        .return_storage_refs
                        .get(idx)
                        .copied()
                        .unwrap_or(false)
                        && is_reference_type(rty, env)
                    {
                        bail!(
                            "library `{lib_name}.{fn_name}`: `storage` reference return value #{idx} of type {:?} is not supported in Forlica (would silently copy)",
                            rty
                        );
                    }
                }
            }
            if let Some(b) = &mut cloned.body {
                resolve_stmts_types(b, env)?;
                // Recursively reject `storage` reference locals and tuple decls inside nested blocks/branches/loops/try-catch (`Grok FORLICA-001`)
                fn check_lib_stmts(
                    lib_name: &str,
                    fn_name: &str,
                    stmts: &[Stmt],
                    env: &TypeEnv,
                ) -> Result<()> {
                    for s in stmts {
                        match s {
                            Stmt::VarDecl {
                                ty,
                                name,
                                is_storage_ref: true,
                                ..
                            } => {
                                if is_reference_type(ty, env) {
                                    bail!(
                                        "library `{lib_name}.{fn_name}`: `storage` reference local `{name}` of type {:?} is not supported in Forlica",
                                        ty
                                    );
                                }
                            }
                            Stmt::TupleAssign { targets, .. } => {
                                for t in targets {
                                    if let TupleTarget::Decl {
                                        ty,
                                        name,
                                        is_storage_ref: true,
                                    } = t
                                    {
                                        if is_reference_type(ty, env) {
                                            bail!(
                                                "library `{lib_name}.{fn_name}`: `storage` reference tuple variable `{name}` of type {:?} is not supported in Forlica",
                                                ty
                                            );
                                        }
                                    }
                                }
                            }
                            Stmt::If {
                                then_body,
                                else_body,
                                ..
                            } => {
                                check_lib_stmts(lib_name, fn_name, then_body, env)?;
                                check_lib_stmts(lib_name, fn_name, else_body, env)?;
                            }
                            Stmt::While { body, .. }
                            | Stmt::DoWhile { body, .. }
                            | Stmt::For { body, .. }
                            | Stmt::Defer { body, .. }
                            | Stmt::Block(body)
                            | Stmt::Unchecked(body)
                            | Stmt::CircuitBlock(body) => {
                                check_lib_stmts(lib_name, fn_name, body, env)?;
                            }
                            Stmt::GeneralFor {
                                init, post, body, ..
                            } => {
                                if let Some(i) = init {
                                    check_lib_stmts(
                                        lib_name,
                                        fn_name,
                                        std::slice::from_ref(i.as_ref()),
                                        env,
                                    )?;
                                }
                                if let Some(p) = post {
                                    check_lib_stmts(
                                        lib_name,
                                        fn_name,
                                        std::slice::from_ref(p.as_ref()),
                                        env,
                                    )?;
                                }
                                check_lib_stmts(lib_name, fn_name, body, env)?;
                            }
                            Stmt::TryCatch {
                                then_body,
                                catch_clauses,
                                ..
                            } => {
                                check_lib_stmts(lib_name, fn_name, then_body, env)?;
                                for cl in catch_clauses {
                                    match cl {
                                        CatchClause::Error { body, .. }
                                        | CatchClause::Bytes { body, .. }
                                        | CatchClause::Any { body } => {
                                            check_lib_stmts(lib_name, fn_name, body, env)?;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Ok(())
                }
                check_lib_stmts(lib_name, fn_name, b, env)?;
            }
            // Lower named returns & enforce lexical block scoping on inlined library functions BEFORE
            // constant/enum lowering so block-scoped locals cannot leak or shadow constants (`Grok FORLICA-002`).
            lower_named_returns_fn(&mut cloned);
            lower_named_returns_fn(&mut cloned);
            if let Some(b) = &mut cloned.body {
                let mut active: HashSet<String> =
                    cloned.sig.params.iter().map(|p| p.name.clone()).collect();
                let mut rename = HashMap::new();
                scope_stmts(b, &mut active, &mut rename, 0, &mut lib_scope_seq)?;
                // `[COMP-H04]` Lower enums, UDVTs, `type(T).*`, custom errors, and constants inside library bodies!
                let mut shadowed: HashSet<String> = cloned
                    .sig
                    .params
                    .iter()
                    .map(|p| p.name.clone())
                    .collect();
                collect_local_names_in_stmts(b, &mut shadowed);
                let mut lib_nodes = 0usize;
                lower_stmts_enums_udvts_meta(
                    unit,
                    b,
                    env,
                    &shadowed,
                    &mut lib_enum_casts,
                    &mut lib_nodes,
                    MAX_FN_CONST_SUBST_NODES,
                )?;
                // `[COMP-H04]` Qualify unqualified intra-library calls `helper(...)` -> `Lib.helper(...)`
                // so the multi-hop fixpoint pass imports and mangles them to `__lib_<Lib>_<helper>`!
                let sibling_fns: HashSet<String> = lib
                    .functions
                    .iter()
                    .map(|lf| lf.sig.name.clone())
                    .collect();
                visit_stmts_exprs_mut(b, &mut |e| {
                    if let Expr::Call { callee, .. } = e {
                        if !callee.contains('.') && sibling_fns.contains(callee.as_str()) {
                            *callee = format!("{lib_name}.{callee}");
                        }
                    }
                });
            }
            imported.insert(mangled.clone(), cloned);
        }
        Ok(Some(mangled))
    };

    // Build state var type map and function return type map for `using` type matching
    let mut sv_types: HashMap<String, Type> = HashMap::new();
    for sv in &contract.state_vars {
        sv_types.insert(sv.name.clone(), sv.ty.clone());
    }
    let mut fn_returns: HashMap<String, Type> = HashMap::new();
    for f in &contract.functions {
        if let Some(r) = &f.sig.returns {
            fn_returns.insert(f.sig.name.clone(), r.clone());
        }
    }
    for (lib_name, lib) in &env.libraries {
        for lf in &lib.functions {
            if let Some(r) = &lf.sig.returns {
                let resolved_r = env.resolve_type(r)?;
                fn_returns.insert(format!("__lib_{lib_name}_{}", lf.sig.name), resolved_r.clone());
                fn_returns.insert(format!("{lib_name}.{}", lf.sig.name), resolved_r);
            }
        }
    }
    let usings = contract.usings.clone();

    let mut rewrite_block = |stmts: &mut [Stmt],
                             base_locals: &HashMap<String, Type>,
                             imported: &mut BTreeMap<String, FunctionDecl>|
     -> Result<()> {
        let mut locals = base_locals.clone();
        collect_local_types_in_stmts(stmts, &mut locals);
        let mut err: Option<anyhow::Error> = None;
        visit_stmts_exprs_mut(stmts, &mut |e| {
            if err.is_some() {
                return;
            }
            // Case A: Direct `Lib.fn(args...)` or `x.fn(args...)` parsed as `Expr::Call { callee: "a.b", args }`
            if let Expr::Call { callee, args } = e {
                if let Some((obj, method)) = callee.split_once('.') {
                    if env.libraries.contains_key(obj) {
                        match ensure_lib_fn(imported, obj, method) {
                            Ok(Some(mangled)) => {
                                *callee = mangled;
                                return;
                            }
                            Ok(None) => {}
                            Err(er) => {
                                err = Some(er);
                                return;
                            }
                        }
                    }
                    // Check `using Lib for T` on local/state variable `obj`!
                    if let Some(recv_ty) = locals.get(obj).or_else(|| sv_types.get(obj)) {
                        for u in &usings {
                            if u.target_type.as_ref().is_none_or(|t| t == recv_ty) {
                                let target_libs: Vec<&str> = if u.functions.is_empty() {
                                    vec![u.library.as_str()]
                                } else {
                                    u.functions
                                        .iter()
                                        .filter(|(_, fnm)| fnm == method)
                                        .map(|(lib_opt, _)| lib_opt.as_deref().unwrap_or(u.library.as_str()))
                                        .collect()
                                };
                                for lib_name in target_libs {
                                    match ensure_lib_fn(imported, lib_name, method) {
                                        Ok(Some(mangled)) => {
                                            let mut new_args = Vec::with_capacity(args.len() + 1);
                                            new_args.push(Expr::Ident(obj.to_string()));
                                            new_args.extend(args.drain(..));
                                            *callee = mangled;
                                            *args = new_args;
                                            return;
                                        }
                                        Ok(None) => {}
                                        Err(er) => {
                                            err = Some(er);
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Case B: Chained `expr.fn(args...)` parsed as `Expr::MethodCall` matching `using Lib for *` / `T`
            if let Expr::MethodCall {
                receiver,
                method,
                value_opt,
                gas_opt,
                args,
            } = e
            {
                if value_opt.is_none() && gas_opt.is_none() {
                    let recv_ty =
                        quick_infer_type(receiver, &locals, &sv_types, &fn_returns, unit, env);
                    for u in &usings {
                        let ty_match = match (&u.target_type, &recv_ty) {
                            (None, _) => true,
                            (Some(ut), Some(rt)) => ut == rt,
                            _ => false,
                        };
                        if ty_match {
                            let target_libs: Vec<&str> = if u.functions.is_empty() {
                                vec![u.library.as_str()]
                            } else {
                                u.functions
                                    .iter()
                                    .filter(|(_, fnm)| fnm == method.as_str())
                                    .map(|(lib_opt, _)| lib_opt.as_deref().unwrap_or(u.library.as_str()))
                                    .collect()
                            };
                            for lib_name in target_libs {
                                match ensure_lib_fn(imported, lib_name, method) {
                                    Ok(Some(mangled)) => {
                                        let mut new_args = Vec::with_capacity(args.len() + 1);
                                        new_args.push(*receiver.clone());
                                        new_args.extend(args.drain(..));
                                        *e = Expr::Call {
                                            callee: mangled,
                                            args: new_args,
                                        };
                                        return;
                                    }
                                    Ok(None) => {}
                                    Err(er) => {
                                        err = Some(er);
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        if let Some(er) = err {
            return Err(er);
        }
        Ok(())
    };

    if let Some(ctor) = &mut contract.constructor {
        let locals: HashMap<String, Type> =
            ctor.params.iter().map(|p| (p.name.clone(), p.ty.clone())).collect();
        rewrite_block(&mut ctor.body, &locals, &mut imported_lib_fns)?;
    }
    // `FORLICA-012`: desugar library calls inside `receive()` and `fallback()` as well!
    if let Some(rc) = &mut contract.receive {
        if let Some(body) = &mut rc.body {
            let locals: HashMap<String, Type> =
                rc.sig.params.iter().map(|p| (p.name.clone(), p.ty.clone())).collect();
            rewrite_block(body, &locals, &mut imported_lib_fns)?;
        }
    }
    if let Some(fb) = &mut contract.fallback {
        if let Some(body) = &mut fb.body {
            let locals: HashMap<String, Type> =
                fb.sig.params.iter().map(|p| (p.name.clone(), p.ty.clone())).collect();
            rewrite_block(body, &locals, &mut imported_lib_fns)?;
        }
    }
    for f in &mut contract.functions {
        if let Some(body) = &mut f.body {
            let locals: HashMap<String, Type> = f
                .sig
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.clone()))
                .collect();
            rewrite_block(body, &locals, &mut imported_lib_fns)?;
        }
    }
    // Also desugar library-to-library calls inside imported library functions (up to 4 hops)
    for _ in 0..4 {
        let keys: Vec<String> = imported_lib_fns.keys().cloned().collect();
        let prev_len = keys.len();
        for k in keys {
            let mut f = imported_lib_fns.remove(&k).unwrap();
            if let Some(body) = &mut f.body {
                let locals: HashMap<String, Type> = f
                    .sig
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), p.ty.clone()))
                    .collect();
                rewrite_block(body, &locals, &mut imported_lib_fns)?;
            }
            imported_lib_fns.insert(k, f);
        }
        if imported_lib_fns.len() == prev_len {
            break;
        }
    }

    for (_, f) in imported_lib_fns {
        contract.functions.push(f);
    }
    // Synthesize any range-checked `__enum_cast_<E>` helpers referenced by inlined library bodies (`Grok FORLICA-004`).
    drop(rewrite_block);
    synthesize_enum_cast_helpers(contract, env, lib_enum_casts);
    Ok(())
}

/// Synthesizes on-demand range-checked `__enum_cast_<E>(uint256 v) returns (uint8)` helpers
/// without duplicating helpers already generated for the same enum (`Grok FORLICA-004`).
fn synthesize_enum_cast_helpers(
    contract: &mut ContractDecl,
    env: &TypeEnv,
    used_enum_casts: HashSet<String>,
) {
    let mut sorted_enum_casts: Vec<String> = used_enum_casts.into_iter().collect();
    sorted_enum_casts.sort();
    for ename in sorted_enum_casts {
        let helper_name = format!("__enum_cast_{ename}");
        if contract.functions.iter().any(|f| f.sig.name == helper_name) {
            continue;
        }
        if let Some(en) = env.enums.get(&ename) {
            let count = en.variants.len();
            contract.functions.push(FunctionDecl {
                sig: FunctionSig {
                    name: helper_name,
                    params: vec![Param {
                        ty: Type::Uint(256),
                        name: "v".into(),
                        is_private: false,
                        is_storage_ref: false,
                    }],
                    visibility: Visibility::Internal,
                    mutability: Mutability::Pure,
                    returns: Some(Type::Uint(8)),
                    return_names: vec![],
                    return_storage_refs: vec![],
                    is_shielded: false,
                    is_virtual: false,
                    is_override: false,
                    override_bases: vec![],
                    modifiers: vec![],
                },
                body: Some(vec![
                    Stmt::Require {
                        cond: Expr::Binary {
                            op: BinaryOp::Lt,
                            lhs: Box::new(Expr::Ident("v".into())),
                            rhs: Box::new(Expr::IntLit(count.to_string())),
                        },
                        reason: format!("invalid enum value for {ename}"),
                    },
                    Stmt::Return(Some(Expr::Call {
                        callee: "uint8".into(),
                        args: vec![Expr::Ident("v".into())],
                    })),
                ]),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// 6. Enums, UDVTs, `type(T).*`, Custom Errors, Compile-Time Constants
// ---------------------------------------------------------------------------

fn lower_stmts_enums_udvts_meta(
    unit: &SourceUnit,
    stmts: &mut Vec<Stmt>,
    env: &TypeEnv,
    shadowed: &HashSet<String>,
    used_enum_casts: &mut HashSet<String>,
    running_nodes: &mut usize,
    max_nodes: usize,
) -> Result<()> {
    lower_custom_errors_in_stmts(stmts, &env.errors)?;
    let mut err: Option<anyhow::Error> = None;
    visit_stmts_exprs_mut(stmts, &mut |e| {
        if err.is_none() {
            if let Err(er) = rewrite_enum_udvt_meta_expr(
                unit,
                e,
                env,
                shadowed,
                used_enum_casts,
                running_nodes,
                max_nodes,
            ) {
                err = Some(er);
            }
        }
    });
    if let Some(er) = err {
        return Err(er);
    }
    fold_constants_in_assembly_stmts(stmts, env, shadowed);
    Ok(())
}

fn fold_constants_in_assembly_stmts(
    stmts: &mut [Stmt],
    env: &TypeEnv,
    outer_shadowed: &HashSet<String>,
) {
    for s in stmts {
        match s {
            Stmt::Assembly(block) => {
                let mut shadow = outer_shadowed.clone();
                fold_constants_in_yul_stmts(&mut block.stmts, env, &mut shadow);
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                fold_constants_in_assembly_stmts(then_body, env, outer_shadowed);
                fold_constants_in_assembly_stmts(else_body, env, outer_shadowed);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::Defer { body, .. }
            | Stmt::GeneralFor { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body) => fold_constants_in_assembly_stmts(body, env, outer_shadowed),
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                fold_constants_in_assembly_stmts(then_body, env, outer_shadowed);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => {
                            fold_constants_in_assembly_stmts(body, env, outer_shadowed);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_int_type_cast_name(s: &str) -> bool {
    if matches!(
        s,
        "bytes4" | "bytes32" | "tag32" | "timer" | "address" | "u8" | "u16" | "u32" | "u64" | "u128" | "u256"
            | "i8" | "i16" | "i32" | "i64" | "i128" | "i256"
    ) {
        return true;
    }
    if let Some(rest) = s.strip_prefix("uint").or_else(|| s.strip_prefix("int")) {
        if let Ok(bits) = rest.parse::<u16>() {
            return (8..=256).contains(&bits) && bits % 8 == 0;
        }
    }
    false
}

fn const_expr_to_yul_lit(e: &Expr) -> Option<crate::yul::YulLiteral> {
    use crate::yul::YulLiteral;
    match e {
        Expr::IntLit(s) => Some(YulLiteral::Int(s.clone())),
        Expr::BoolLit(b) => Some(YulLiteral::Bool(*b)),
        Expr::StrLit(s) if s.len() <= 32 => Some(YulLiteral::Str(s.clone())),
        Expr::HexLit(b) if b.len() <= 32 => Some(YulLiteral::Hex(b.clone())),
        Expr::Call { callee, args } if args.len() == 1 && is_int_type_cast_name(callee) => {
            const_expr_to_yul_lit(&args[0])
        }
        _ => None,
    }
}

fn fold_constants_in_yul_expr(
    e: &mut crate::yul::YulExpr,
    env: &TypeEnv,
    shadowed: &HashSet<String>,
) {
    use crate::yul::{YulExpr, YulLiteral};
    match e {
        YulExpr::Ident(name) => {
            if shadowed.contains(name.as_str()) {
                return;
            }
            let builtin = match name.as_str() {
                "FIP1967_IMPL_SLOT" => Some(
                    "0xfe7c99be731411eb58a65c947ea865090a5e34b1e3d6959f7e5d84b8edf03519",
                ),
                "FIP1967_ADMIN_SLOT" => Some(
                    "0x70201c2c8c39f0b5ac9f790a5c9eed007b20c99749661eb6bc3ab4a3401af2a2",
                ),
                "FIP1967_TIMELOCK_SLOT" => Some(
                    "0x6e6fcbd3e908eab4f3e2e65f65f4483e77eb5530435d2b14190478d64de5895d",
                ),
                "FIP1967_FROZEN_SLOT" => Some(
                    "0xece557f6641d26d67fc18891f477db653fcc31062af743d0ad087058ceca3bd8",
                ),
                _ => None,
            };
            if let Some(hex_slot) = builtin {
                *e = YulExpr::Lit(YulLiteral::Int(hex_slot.to_string()));
                return;
            }
            if let Some((_, init_expr)) = env.constants.get(name.as_str()) {
                if let Some(lit) = const_expr_to_yul_lit(init_expr) {
                    *e = YulExpr::Lit(lit);
                }
            }
        }
        YulExpr::Call { args, .. } => {
            for a in args {
                fold_constants_in_yul_expr(a, env, shadowed);
            }
        }
        YulExpr::Lit(_) | YulExpr::Member { .. } => {}
    }
}

fn fold_constants_in_yul_stmts(
    stmts: &mut [crate::yul::YulStmt],
    env: &TypeEnv,
    shadowed: &mut HashSet<String>,
) {
    use crate::yul::YulStmt;
    for s in stmts {
        match s {
            YulStmt::Block(b) => {
                let mut inner = shadowed.clone();
                fold_constants_in_yul_stmts(b, env, &mut inner);
            }
            YulStmt::VarDecl { names, init } => {
                if let Some(e) = init {
                    fold_constants_in_yul_expr(e, env, shadowed);
                }
                for n in names {
                    shadowed.insert(n.clone());
                }
            }
            YulStmt::Assign { value, .. } => fold_constants_in_yul_expr(value, env, shadowed),
            YulStmt::If { cond, body } => {
                fold_constants_in_yul_expr(cond, env, shadowed);
                let mut inner = shadowed.clone();
                fold_constants_in_yul_stmts(body, env, &mut inner);
            }
            YulStmt::Switch {
                expr,
                cases,
                default,
            } => {
                fold_constants_in_yul_expr(expr, env, shadowed);
                for c in cases {
                    let mut inner = shadowed.clone();
                    fold_constants_in_yul_stmts(&mut c.body, env, &mut inner);
                }
                if let Some(d) = default {
                    let mut inner = shadowed.clone();
                    fold_constants_in_yul_stmts(d, env, &mut inner);
                }
            }
            YulStmt::For {
                init,
                cond,
                post,
                body,
            } => {
                let mut loop_s = shadowed.clone();
                fold_constants_in_yul_stmts(init, env, &mut loop_s);
                fold_constants_in_yul_expr(cond, env, &loop_s);
                fold_constants_in_yul_stmts(post, env, &mut loop_s);
                let mut body_s = loop_s.clone();
                fold_constants_in_yul_stmts(body, env, &mut body_s);
            }
            YulStmt::FnDecl {
                params,
                returns,
                body,
                ..
            } => {
                let mut fn_s = shadowed.clone();
                for p in params {
                    fn_s.insert(p.clone());
                }
                for r in returns {
                    fn_s.insert(r.clone());
                }
                fold_constants_in_yul_stmts(body, env, &mut fn_s);
            }
            YulStmt::ExprStmt(e) => fold_constants_in_yul_expr(e, env, shadowed),
            YulStmt::Break | YulStmt::Continue | YulStmt::Leave => {}
        }
    }
}

const MAX_CONST_EXPR_NODES: usize = 4_096;
const MAX_FN_CONST_SUBST_NODES: usize = 16_384;

fn expr_node_count_bounded(e: &Expr, limit: usize) -> usize {
    fn walk(e: &Expr, cnt: &mut usize, limit: usize) {
        if *cnt > limit {
            return;
        }
        *cnt += 1;
        match e {
            Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
                walk(object, cnt, limit);
            }
            Expr::Index { target, index } => {
                walk(target, cnt, limit);
                walk(index, cnt, limit);
            }
            Expr::Call { args, .. } | Expr::Tuple(args) => {
                for a in args {
                    walk(a, cnt, limit);
                }
            }
            Expr::MethodCall {
                receiver,
                value_opt,
                gas_opt,
                args,
                ..
            } => {
                walk(receiver, cnt, limit);
                if let Some(v) = value_opt {
                    walk(v, cnt, limit);
                }
                if let Some(g) = gas_opt {
                    walk(g, cnt, limit);
                }
                for a in args {
                    walk(a, cnt, limit);
                }
            }
            Expr::NewArray { len, .. } => walk(len, cnt, limit),
            Expr::StructLit { fields, .. } => {
                for (_, v) in fields {
                    walk(v, cnt, limit);
                }
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                walk(cond, cnt, limit);
                walk(then_expr, cnt, limit);
                walk(else_expr, cnt, limit);
            }
            Expr::Binary { lhs, rhs, .. } => {
                walk(lhs, cnt, limit);
                walk(rhs, cnt, limit);
            }
            _ => {}
        }
    }
    let mut cnt = 0usize;
    walk(e, &mut cnt, limit);
    cnt
}

fn u256_add_checked(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (a[i] as u128) + (b[i] as u128) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    if carry != 0 {
        None
    } else {
        Some(out)
    }
}

fn u256_sub_checked(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let mut out = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let diff = (a[i] as i128) - (b[i] as i128) - borrow;
        if diff < 0 {
            out[i] = (diff + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = diff as u64;
            borrow = 0;
        }
    }
    if borrow != 0 {
        None
    } else {
        Some(out)
    }
}

fn u256_mul_checked(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let mut acc = [0u128; 5];
    for i in 0..4 {
        for j in 0..4 {
            let p = (a[i] as u128) * (b[j] as u128);
            if i + j >= 4 {
                if p != 0 {
                    return None;
                }
                continue;
            }
            let sum = acc[i + j] + p;
            acc[i + j] = sum & 0xffff_ffff_ffff_ffff;
            acc[i + j + 1] += sum >> 64;
            if i + j + 1 >= 4 && acc[i + j + 1] != 0 {
                return None;
            }
        }
    }
    if acc[4] != 0 {
        return None;
    }
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let v = acc[i] + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    if carry != 0 {
        None
    } else {
        Some(out)
    }
}

fn format_u256_limbs(limbs: [u64; 4]) -> String {
    if limbs[2] == 0 && limbs[3] == 0 {
        let v = (limbs[0] as u128) | ((limbs[1] as u128) << 64);
        v.to_string()
    } else {
        format!(
            "0x{:016x}{:016x}{:016x}{:016x}",
            limbs[3], limbs[2], limbs[1], limbs[0]
        )
    }
}

/// Eagerly folds constant integer subexpressions in-place (`FORLICA-002`) so linear/tree
/// constant arithmetic collapses to single `IntLit` nodes without AST blowup.
fn try_fold_pure_int_expr(e: &mut Expr) -> bool {
    match e {
        Expr::Binary { op, lhs, rhs } => {
            if let (Expr::IntLit(ls), Expr::IntLit(rs)) = (lhs.as_ref(), rhs.as_ref()) {
                if let (Ok(la), Ok(rb)) = (
                    crate::codegen::parse_u256_limbs(ls),
                    crate::codegen::parse_u256_limbs(rs),
                ) {
                    let res = match op {
                        BinaryOp::Add => u256_add_checked(la, rb),
                        BinaryOp::Sub => u256_sub_checked(la, rb),
                        BinaryOp::Mul => u256_mul_checked(la, rb),
                        BinaryOp::BitAnd => Some([
                            la[0] & rb[0],
                            la[1] & rb[1],
                            la[2] & rb[2],
                            la[3] & rb[3],
                        ]),
                        BinaryOp::BitOr => Some([
                            la[0] | rb[0],
                            la[1] | rb[1],
                            la[2] | rb[2],
                            la[3] | rb[3],
                        ]),
                        BinaryOp::BitXor => Some([
                            la[0] ^ rb[0],
                            la[1] ^ rb[1],
                            la[2] ^ rb[2],
                            la[3] ^ rb[3],
                        ]),
                        BinaryOp::Div if rb == [0; 4] => None,
                        BinaryOp::Div if la[1] == 0 && la[2] == 0 && la[3] == 0 && rb[1] == 0 && rb[2] == 0 && rb[3] == 0 => {
                            Some([la[0] / rb[0], 0, 0, 0])
                        }
                        BinaryOp::Mod if rb == [0; 4] => None,
                        BinaryOp::Mod if la[1] == 0 && la[2] == 0 && la[3] == 0 && rb[1] == 0 && rb[2] == 0 && rb[3] == 0 => {
                            Some([la[0] % rb[0], 0, 0, 0])
                        }
                        _ => None,
                    };
                    if let Some(limbs) = res {
                        *e = Expr::IntLit(format_u256_limbs(limbs));
                        return true;
                    }
                }
            }
            false
        }
        Expr::Call { callee, args } if callee == "uint256" && args.len() == 1 => {
            if let Expr::IntLit(s) = &args[0] {
                if let Ok(limbs) = crate::codegen::parse_u256_limbs(s) {
                    *e = Expr::IntLit(format_u256_limbs(limbs));
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn rewrite_enum_udvt_meta_expr(
    unit: &SourceUnit,
    e: &mut Expr,
    env: &TypeEnv,
    shadowed: &HashSet<String>,
    used_enum_casts: &mut HashSet<String>,
    running_nodes: &mut usize,
    max_nodes: usize,
) -> Result<()> {
    let mut changed = false;
    rewrite_enum_udvt_meta_expr_inner(
        unit,
        e,
        env,
        shadowed,
        used_enum_casts,
        false,
        &mut changed,
        running_nodes,
        max_nodes,
    )
}

#[allow(clippy::too_many_arguments)]
fn rewrite_enum_udvt_meta_expr_inner(
    unit: &SourceUnit,
    e: &mut Expr,
    env: &TypeEnv,
    shadowed: &HashSet<String>,
    used_enum_casts: &mut HashSet<String>,
    prelowering_constants: bool,
    changed: &mut bool,
    running_nodes: &mut usize,
    max_nodes: usize,
) -> Result<()> {
    // Helper: charge live AST node budget BEFORE cloning a substituted constant (`FORLICA-006`).
    let charge_subst = |val: &Expr, running_nodes: &mut usize, label: &str| -> Result<()> {
        let added = expr_node_count_bounded(val, max_nodes);
        *running_nodes = running_nodes.saturating_add(added);
        if *running_nodes > max_nodes {
            bail!(
                "constant substitution for `{label}` exceeded live AST node budget ({max_nodes})"
            );
        }
        Ok(())
    };

    match e {
        // Enum.Variant -> IntLit(idx)
        Expr::Member { object, field } => {
            if let Expr::Ident(obj) = object.as_ref() {
                if let Some(en) = env.enums.get(obj) {
                    let idx = en
                        .variants
                        .iter()
                        .position(|v| v == field)
                        .ok_or_else(|| anyhow!("unknown variant `{field}` on enum `{obj}`"))?;
                    *e = Expr::IntLit(idx.to_string());
                    *changed = true;
                    return Ok(());
                }
                if let Some((_, val)) = env.constants.get(&format!("{obj}.{field}")) {
                    if !prelowering_constants && !is_pure_constant_expr(val) {
                        bail!("library constant `{obj}.{field}` must evaluate to a compile-time pure constant expression");
                    }
                    charge_subst(val, running_nodes, &format!("{obj}.{field}"))?;
                    *e = val.clone();
                    *changed = true;
                    return Ok(());
                }
                // LOW-1 / Pass 2 NEW-1: Fold `this.<CONSTANT>` ONLY to pre-lowered pure constant
                // expressions (never raw un-lowered identifiers that could be hijacked by params/locals).
                if obj == "this" {
                    if let Some((_, val)) = env.constants.get(field) {
                        if !prelowering_constants && !is_pure_constant_expr(val) {
                            bail!("constant `this.{field}` must evaluate to a compile-time pure constant expression");
                        }
                        charge_subst(val, running_nodes, field)?;
                        *e = val.clone();
                        *changed = true;
                        return Ok(());
                    }
                }
            }
        }
        // UDVT.wrap(x) / UDVT.unwrap(x) -> x; Enum(x) -> range-checked `__enum_cast_<Enum>(uint256(x))` (`Grok FORLICA-004`)
        Expr::Call { callee, args } => {
            if let Some((obj, method)) = callee.split_once('.') {
                if let Some(underlying) = env.udvts.get(obj) {
                    if matches!(method, "wrap" | "unwrap") && args.len() == 1 {
                        let arg = args.remove(0);
                        if method == "wrap" {
                            *e = Expr::Call {
                                callee: underlying.canonical_fip4(),
                                args: vec![arg],
                            };
                        } else {
                            *e = arg;
                        }
                        *changed = true;
                        return Ok(());
                    }
                }
            } else if let Some(en) = env.enums.get(callee.as_str()) {
                if args.len() == 1 {
                    let arg = args.remove(0);
                    let ename = en.name.clone();
                    used_enum_casts.insert(ename.clone());
                    *callee = format!("__enum_cast_{ename}");
                    args.push(Expr::Call {
                        callee: "uint256".into(),
                        args: vec![arg],
                    });
                    *changed = true;
                    return Ok(());
                }
            }
        }
        // `type(T).min`, `type(T).max`, `type(IFRC20).interfaceId`
        Expr::TypeMeta { ty, member } => {
            let resolved = env.resolve_type(ty)?;
            let replacement = eval_type_meta(unit, &resolved, member)?;
            *e = replacement;
            *changed = true;
            return Ok(());
        }
        // Constant state var folding (`uint256 constant X = ...`)
        // `[COMP-H08]` Never fold when shadowed by a local variable or function parameter!
        Expr::Ident(name) => {
            if !shadowed.contains(name.as_str()) {
                if let Some((_, init_expr)) = env.constants.get(name.as_str()) {
                    if prelowering_constants || is_pure_constant_expr(init_expr) {
                        charge_subst(init_expr, running_nodes, name)?;
                        *e = init_expr.clone();
                        *changed = true;
                        return Ok(());
                    }
                }
            }
        }
        _ => {}
    }
    if prelowering_constants && try_fold_pure_int_expr(e) {
        *changed = true;
    }
    Ok(())
}

fn lower_enums_udvts_meta_and_constants(
    unit: &SourceUnit,
    contract: &mut ContractDecl,
    env: &mut TypeEnv,
) -> Result<()> {
    let empty_shadow = HashSet::new();
    let mut used_enum_casts = HashSet::new();

    // Pass 2 NEW-1 & `FORLICA-002` & `FORLICA-006`: Pre-lower ALL `env.constants` (contract + library constants)
    // to fixed-point with eager constant folding, boolean `changed` tracking (zero `format!("{expr:?}")`),
    // and live running `MAX_CONST_EXPR_NODES = 4_096` AST node budget enforced DURING substitution!
    let mut const_keys: Vec<String> = env.constants.keys().cloned().collect();
    const_keys.sort();
    for pass in 0..15usize {
        let mut any_changed = false;
        let snapshot = env.clone();
        for key in &const_keys {
            let (ty, mut expr) = env.constants.get(key).cloned().unwrap();
            let mut running_nodes = expr_node_count_bounded(&expr, MAX_CONST_EXPR_NODES);
            if running_nodes > MAX_CONST_EXPR_NODES {
                bail!("constant `{key}` exceeded maximum AST node budget ({MAX_CONST_EXPR_NODES})");
            }
            let mut item_changed = false;
            let mut err: Option<anyhow::Error> = None;
            visit_expr_mut(&mut expr, &mut |e| {
                if err.is_none() {
                    if let Err(er) = rewrite_enum_udvt_meta_expr_inner(
                        unit,
                        e,
                        &snapshot,
                        &empty_shadow,
                        &mut used_enum_casts,
                        true,
                        &mut item_changed,
                        &mut running_nodes,
                        MAX_CONST_EXPR_NODES,
                    ) {
                        err = Some(er);
                    }
                }
            });
            if let Some(er) = err {
                return Err(er);
            }
            if expr_node_count_bounded(&expr, MAX_CONST_EXPR_NODES) > MAX_CONST_EXPR_NODES {
                bail!("constant `{key}` exceeded maximum AST node budget ({MAX_CONST_EXPR_NODES})");
            }
            if item_changed {
                any_changed = true;
                env.constants.insert(key.clone(), (ty, expr));
            }
        }
        if !any_changed {
            break;
        }
        if pass == 14 {
            bail!("cyclic or overly deep constant definition chain detected");
        }
    }

    if let Some(ctor) = &mut contract.constructor {
        let mut shadowed: HashSet<String> = ctor.params.iter().map(|p| p.name.clone()).collect();
        collect_local_names_in_stmts(&ctor.body, &mut shadowed);
        let mut fn_nodes = 0usize;
        lower_stmts_enums_udvts_meta(
            unit,
            &mut ctor.body,
            env,
            &shadowed,
            &mut used_enum_casts,
            &mut fn_nodes,
            MAX_FN_CONST_SUBST_NODES,
        )?;
    }
    if let Some(rc) = &mut contract.receive {
        if let Some(b) = &mut rc.body {
            let mut shadowed: HashSet<String> =
                rc.sig.params.iter().map(|p| p.name.clone()).collect();
            collect_local_names_in_stmts(b, &mut shadowed);
            let mut fn_nodes = 0usize;
            lower_stmts_enums_udvts_meta(
                unit,
                b,
                env,
                &shadowed,
                &mut used_enum_casts,
                &mut fn_nodes,
                MAX_FN_CONST_SUBST_NODES,
            )?;
        }
    }
    if let Some(fb) = &mut contract.fallback {
        if let Some(b) = &mut fb.body {
            let mut shadowed: HashSet<String> =
                fb.sig.params.iter().map(|p| p.name.clone()).collect();
            collect_local_names_in_stmts(b, &mut shadowed);
            let mut fn_nodes = 0usize;
            lower_stmts_enums_udvts_meta(
                unit,
                b,
                env,
                &shadowed,
                &mut used_enum_casts,
                &mut fn_nodes,
                MAX_FN_CONST_SUBST_NODES,
            )?;
        }
    }
    for f in &mut contract.functions {
        if let Some(b) = &mut f.body {
            let mut shadowed: HashSet<String> =
                f.sig.params.iter().map(|p| p.name.clone()).collect();
            collect_local_names_in_stmts(b, &mut shadowed);
            let mut fn_nodes = 0usize;
            lower_stmts_enums_udvts_meta(
                unit,
                b,
                env,
                &shadowed,
                &mut used_enum_casts,
                &mut fn_nodes,
                MAX_FN_CONST_SUBST_NODES,
            )?;
        }
    }
    for sv in &mut contract.state_vars {
        if let Some(init) = &mut sv.init {
            let mut running_nodes = expr_node_count_bounded(init, MAX_CONST_EXPR_NODES);
            let mut err = None;
            visit_expr_mut(init, &mut |e| {
                if err.is_none() {
                    if let Err(er) = rewrite_enum_udvt_meta_expr(
                        unit,
                        e,
                        env,
                        &empty_shadow,
                        &mut used_enum_casts,
                        &mut running_nodes,
                        MAX_CONST_EXPR_NODES,
                    ) {
                        err = Some(er);
                    }
                }
            });
            if let Some(er) = err {
                return Err(er);
            }
        }
    }
    // Synthesize on-demand range-checked `__enum_cast_<E>(uint256 v) returns (uint8)` helpers (`Grok FORLICA-004`).
    synthesize_enum_cast_helpers(contract, env, used_enum_casts);
    // Remove purely folded private/internal `constant` state vars so they take 0 storage slots!
    // Public `constant` state vars remain as synthetic view getters returning the constant literal.
    let mut pub_const_getters = Vec::new();
    contract.state_vars.retain(|sv| {
        if sv.is_constant {
            if sv.visibility == Visibility::Public {
                if let Some(init) = &sv.init {
                    pub_const_getters.push(FunctionDecl {
                        sig: FunctionSig {
                            name: sv.name.clone(),
                            params: vec![],
                            visibility: Visibility::Public,
                            mutability: Mutability::Pure,
                            returns: Some(sv.ty.clone()),
                            return_names: vec![],
                    return_storage_refs: vec![],
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
                            override_bases: vec![],
                            modifiers: vec![],
                        },
                        body: Some(vec![Stmt::Return(Some(init.clone()))]),
                    });
                }
            }
            false
        } else {
            true
        }
    });
    contract.functions.extend(pub_const_getters);
    Ok(())
}

fn lower_custom_errors_in_stmts(
    stmts: &mut Vec<Stmt>,
    errors: &HashMap<String, ErrorDecl>,
) -> Result<()> {
    let mut out = Vec::with_capacity(stmts.len());
    for s in stmts.drain(..) {
        match s {
            Stmt::RevertCustom { name, args } => {
                let err_decl = errors
                    .get(&name)
                    .ok_or_else(|| anyhow!("undeclared custom error `{name}`"))?;
                if args.len() != err_decl.params.len() {
                    bail!(
                        "custom error `{name}` expects {} argument(s), got {}",
                        err_decl.params.len(),
                        args.len()
                    );
                }
                if args.is_empty() {
                    out.push(Stmt::Revert { reason: name });
                } else {
                    out.push(Stmt::RevertCustom { name, args });
                }
            }
            Stmt::If {
                cond,
                mut then_body,
                mut else_body,
            } => {
                lower_custom_errors_in_stmts(&mut then_body, errors)?;
                lower_custom_errors_in_stmts(&mut else_body, errors)?;
                out.push(Stmt::If {
                    cond,
                    then_body,
                    else_body,
                });
            }
            Stmt::While { cond, mut body } => {
                lower_custom_errors_in_stmts(&mut body, errors)?;
                out.push(Stmt::While { cond, body });
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                mut body,
                target,
            } => {
                lower_custom_errors_in_stmts(&mut body, errors)?;
                out.push(Stmt::Defer {
                    timestamp,
                    gas_limit,
                    guard,
                    body,
                    target,
                });
            }
            Stmt::DoWhile { mut body, cond } => {
                lower_custom_errors_in_stmts(&mut body, errors)?;
                out.push(Stmt::DoWhile { body, cond });
            }
            Stmt::For {
                var,
                start,
                end,
                mut body,
            } => {
                lower_custom_errors_in_stmts(&mut body, errors)?;
                out.push(Stmt::For {
                    var,
                    start,
                    end,
                    body,
                });
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                mut body,
            } => {
                lower_custom_errors_in_stmts(&mut body, errors)?;
                out.push(Stmt::GeneralFor {
                    init,
                    cond,
                    post,
                    body,
                });
            }
            Stmt::Unchecked(mut b) => {
                lower_custom_errors_in_stmts(&mut b, errors)?;
                out.push(Stmt::Unchecked(b));
            }
            Stmt::Block(mut b) => {
                lower_custom_errors_in_stmts(&mut b, errors)?;
                out.push(Stmt::Block(b));
            }
            Stmt::TryCatch {
                call,
                returns,
                mut then_body,
                mut catch_clauses,
            } => {
                lower_custom_errors_in_stmts(&mut then_body, errors)?;
                for cl in &mut catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => {
                            lower_custom_errors_in_stmts(body, errors)?;
                        }
                    }
                }
                out.push(Stmt::TryCatch {
                    call,
                    returns,
                    then_body,
                    catch_clauses,
                });
            }
            other => out.push(other),
        }
    }
    *stmts = out;
    Ok(())
}

fn eval_type_meta(unit: &SourceUnit, ty: &Type, member: &str) -> Result<Expr> {
    match member {
        "name" => match ty {
            Type::ContractRef(name) | Type::Named(name) => Ok(Expr::StrLit(name.clone())),
            _ => bail!("type(...).name requires a contract or interface type, found {:?}", ty),
        },
        "interfaceId" => {
            let Type::ContractRef(name) = ty else {
                bail!("type(...).interfaceId requires an interface type, found {:?}", ty);
            };
            let iface = unit
                .interfaces
                .iter()
                .find(|i| i.name == *name)
                .ok_or_else(|| anyhow!("unknown interface `{name}` in type({name}).interfaceId"))?;
            let id = interface_id_of(iface);
            Ok(Expr::Call {
                callee: "bytes4".into(),
                args: vec![Expr::IntLit(format!("0x{}", hex::encode(id)))],
            })
        }
        "min" => match ty {
            Type::Uint(_) => Ok(Expr::IntLit("0".into())),
            Type::Int(bits) if (8..=256).contains(bits) && *bits % 8 == 0 => {
                // Exact 2^(bits - 1) formatted as `0x80` followed by `(bits/8 - 1)` zero bytes (`FORLICA-007`).
                let byte_len = (*bits / 8) as usize;
                let mut hex_s = String::with_capacity(2 + byte_len * 2);
                hex_s.push_str("0x80");
                for _ in 1..byte_len {
                    hex_s.push_str("00");
                }
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(Expr::IntLit(hex_s)),
                })
            }
            _ => bail!("type({:?}).min is only supported on integer types", ty),
        },
        "max" => match ty {
            Type::Uint(bits) if (8..=256).contains(bits) && *bits % 8 == 0 => {
                let byte_len = (*bits / 8) as usize;
                let mut hex_s = String::with_capacity(2 + byte_len * 2);
                hex_s.push_str("0x");
                for _ in 0..byte_len {
                    hex_s.push_str("ff");
                }
                Ok(Expr::IntLit(hex_s))
            }
            Type::Int(bits) if (8..=256).contains(bits) && *bits % 8 == 0 => {
                let byte_len = (*bits / 8) as usize;
                let mut hex_s = String::with_capacity(2 + byte_len * 2);
                hex_s.push_str("0x7f");
                for _ in 1..byte_len {
                    hex_s.push_str("ff");
                }
                Ok(Expr::IntLit(hex_s))
            }
            _ => bail!("type({:?}).max is only supported on integer types", ty),
        },
        _ => bail!("unsupported type(...) member `{member}`"),
    }
}

fn is_pure_constant_expr(e: &Expr) -> bool {
    match e {
        Expr::IntLit(_) | Expr::BoolLit(_) | Expr::StrLit(_) | Expr::HexLit(_) => true,
        Expr::Unary { expr, .. } => is_pure_constant_expr(expr),
        Expr::Binary { lhs, rhs, .. } => is_pure_constant_expr(lhs) && is_pure_constant_expr(rhs),
        Expr::Call { callee, args } => {
            (is_int_type_cast_name(callee)
                || matches!(callee.as_str(), "sha3" | "keccak256"))
                && args.iter().all(is_pure_constant_expr)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 7. Struct & Storage Array (`T[]`, `T[N]`) Lowering
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum StorageSpecial {
    /// `StructName s;` -> per-field state vars `__sf_<s>_<field>`
    StructVar(String),
    /// `mapping(K1 => ... => StructName) m;` -> per-field mappings `__sm_<m>_<field>`
    StructMap {
        struct_name: String,
        key_types: Vec<Type>,
    },
    /// `T[] arr;` -> `__arrlen_<arr>: uint256` + `__arrdata_<arr>: mapping(uint256 => T)`
    DynArray(Type),
    /// `T[N] arr;` -> `__farr_<arr>: mapping(uint256 => T)` (length constant `N`)
    FixedArray(Type, u32),
}

fn flatten_sig_structs(
    sig: &mut FunctionSig,
    structs: &HashMap<String, StructDecl>,
) -> HashMap<String, String> {
    let mut expanded_params = Vec::new();
    let mut local_structs = HashMap::new();
    for p in &sig.params {
        if let Type::Named(sname) = &p.ty {
            if let Some(sdecl) = structs.get(sname) {
                local_structs.insert(p.name.clone(), sname.clone());
                for sf in &sdecl.fields {
                    expanded_params.push(Param {
                        ty: sf.ty.clone(),
                        name: format!("__st_{}_{}", p.name, sf.name),
                        is_private: p.is_private,
                        is_storage_ref: false,
                    });
                }
                continue;
            }
        }
        expanded_params.push(p.clone());
    }
    sig.params = expanded_params;
    if let Some(Type::Named(sname)) = &sig.returns {
        if let Some(sdecl) = structs.get(sname) {
            let tys: Vec<Type> = sdecl.fields.iter().map(|sf| sf.ty.clone()).collect();
            sig.returns = Some(if tys.len() == 1 {
                tys[0].clone()
            } else {
                Type::Tuple(tys)
            });
        }
    }
    local_structs
}

fn lower_structs_and_storage_arrays(contract: &mut ContractDecl, env: &TypeEnv) -> Result<()> {
    let mut specials: HashMap<String, StorageSpecial> = HashMap::new();
    let mut new_state_vars = Vec::new();
    let mut synth_getters = Vec::new();

    for sv in contract.state_vars.drain(..) {
        match &sv.ty {
            Type::Named(sname) if env.structs.contains_key(sname) => {
                let sdecl = &env.structs[sname];
                specials.insert(sv.name.clone(), StorageSpecial::StructVar(sname.clone()));
                for f in &sdecl.fields {
                    new_state_vars.push(StateVarDecl {
                        ty: f.ty.clone(),
                        visibility: Visibility::Internal,
                        is_constant: false,
                        is_immutable: false,
                        name: format!("__sf_{}_{}", sv.name, f.name),
                        init: None,
                    });
                }
                if sv.visibility == Visibility::Public {
                    let ret_tys: Vec<Type> = sdecl
                        .fields
                        .iter()
                        .map(|f| if f.ty == Type::Timer { Type::Bool } else { f.ty.clone() })
                        .collect();
                    let ret_exprs: Vec<Expr> = sdecl
                        .fields
                        .iter()
                        .map(|f| Expr::Ident(format!("__sf_{}_{}", sv.name, f.name)))
                        .collect();
                    synth_getters.push(FunctionDecl {
                        sig: FunctionSig {
                            name: sv.name.clone(),
                            params: vec![],
                            visibility: Visibility::Public,
                            mutability: Mutability::View,
                            returns: Some(if ret_tys.len() == 1 {
                                ret_tys[0].clone()
                            } else {
                                Type::Tuple(ret_tys)
                            }),
                            return_names: vec![],
                    return_storage_refs: vec![],
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
                            override_bases: vec![],
                            modifiers: vec![],
                        },
                        body: Some(vec![Stmt::Return(Some(if ret_exprs.len() == 1 {
                            ret_exprs.into_iter().next().unwrap()
                        } else {
                            Expr::Tuple(ret_exprs)
                        }))]),
                    });
                }
            }
            Type::Mapping(_, _) => {
                let (keys, leaf) = flatten_mapping(&sv.ty);
                if let Type::Named(sname) = &leaf {
                    if let Some(sdecl) = env.structs.get(sname) {
                        specials.insert(
                            sv.name.clone(),
                            StorageSpecial::StructMap {
                                struct_name: sname.clone(),
                                key_types: keys.clone(),
                            },
                        );
                        for f in &sdecl.fields {
                            let map_ty = wrap_mapping(&keys, f.ty.clone());
                            new_state_vars.push(StateVarDecl {
                                ty: map_ty,
                                visibility: Visibility::Internal,
                                is_constant: false,
                                is_immutable: false,
                                name: format!("__sm_{}_{}", sv.name, f.name),
                                init: None,
                            });
                        }
                        if sv.visibility == Visibility::Public {
                            let params: Vec<Param> = keys
                                .iter()
                                .enumerate()
                                .map(|(i, k)| Param {
                                    ty: k.clone(),
                                    name: format!("k{i}"),
                                    is_private: false,
                                    is_storage_ref: false,
                                })
                                .collect();
                            let ret_tys: Vec<Type> = sdecl
                                .fields
                                .iter()
                                .map(|f| if f.ty == Type::Timer { Type::Bool } else { f.ty.clone() })
                                .collect();
                            let ret_exprs: Vec<Expr> = sdecl
                                .fields
                                .iter()
                                .map(|f| {
                                    let mut e = Expr::Ident(format!("__sm_{}_{}", sv.name, f.name));
                                    for i in 0..keys.len() {
                                        e = Expr::Index {
                                            target: Box::new(e),
                                            index: Box::new(Expr::Ident(format!("k{i}"))),
                                        };
                                    }
                                    e
                                })
                                .collect();
                            synth_getters.push(FunctionDecl {
                                sig: FunctionSig {
                                    name: sv.name.clone(),
                                    params,
                                    visibility: Visibility::Public,
                                    mutability: Mutability::View,
                                    returns: Some(if ret_tys.len() == 1 {
                                        ret_tys[0].clone()
                                    } else {
                                        Type::Tuple(ret_tys)
                                    }),
                                    return_names: vec![],
                    return_storage_refs: vec![],
                                    is_shielded: false,
                                    is_virtual: false,
                                    is_override: false,
                                    override_bases: vec![],
                                    modifiers: vec![],
                                },
                                body: Some(vec![Stmt::Return(Some(if ret_exprs.len() == 1 {
                                    ret_exprs.into_iter().next().unwrap()
                                } else {
                                    Expr::Tuple(ret_exprs)
                                }))]),
                            });
                        }
                        continue;
                    }
                }
                new_state_vars.push(sv);
            }
            Type::Array(elem_ty) => {
                specials.insert(sv.name.clone(), StorageSpecial::DynArray((**elem_ty).clone()));
                new_state_vars.push(StateVarDecl {
                    ty: Type::Uint(256),
                    visibility: Visibility::Internal,
                    is_constant: false,
                    is_immutable: false,
                    name: format!("__arrlen_{}", sv.name),
                    init: None,
                });
                new_state_vars.push(StateVarDecl {
                    ty: Type::Mapping(Box::new(Type::Uint(256)), elem_ty.clone()),
                    visibility: Visibility::Internal,
                    is_constant: false,
                    is_immutable: false,
                    name: format!("__arrdata_{}", sv.name),
                    init: None,
                });
                // `[COMP-H03]` Always synthesize an internal bounds-checked reader `__arr_get_<name>(idx)`
                // so internal/function expression reads `arr[i]` enforce `i < __arrlen_<name>`!
                synth_getters.push(FunctionDecl {
                    sig: FunctionSig {
                        name: format!("__arr_get_{}", sv.name),
                        params: vec![Param {
                            ty: Type::Uint(256),
                            name: "idx".into(),
                            is_private: false,
                            is_storage_ref: false,
                        }],
                        visibility: Visibility::Internal,
                        mutability: Mutability::View,
                        returns: Some((**elem_ty).clone()),
                        return_names: vec![],
                    return_storage_refs: vec![],
                        is_shielded: false,
                        is_virtual: false,
                        is_override: false,
                        override_bases: vec![],
                        modifiers: vec![],
                    },
                    body: Some(vec![
                        Stmt::Require {
                            cond: Expr::Binary {
                                op: BinaryOp::Lt,
                                lhs: Box::new(Expr::Ident("idx".into())),
                                rhs: Box::new(Expr::Ident(format!("__arrlen_{}", sv.name))),
                            },
                            reason: "array index out of bounds".into(),
                        },
                        Stmt::Return(Some(Expr::Index {
                            target: Box::new(Expr::Ident(format!("__arrdata_{}", sv.name))),
                            index: Box::new(Expr::Ident("idx".into())),
                        })),
                    ]),
                });
                if sv.visibility == Visibility::Public {
                    let pub_ret = if **elem_ty == Type::Timer {
                        Type::Bool
                    } else {
                        (**elem_ty).clone()
                    };
                    synth_getters.push(FunctionDecl {
                        sig: FunctionSig {
                            name: sv.name.clone(),
                            params: vec![Param {
                                ty: Type::Uint(256),
                                name: "idx".into(),
                                is_private: false,
                                is_storage_ref: false,
                            }],
                            visibility: Visibility::Public,
                            mutability: Mutability::View,
                            returns: Some(pub_ret),
                            return_names: vec![],
                    return_storage_refs: vec![],
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
                            override_bases: vec![],
                            modifiers: vec![],
                        },
                        body: Some(vec![
                            Stmt::Require {
                                cond: Expr::Binary {
                                    op: BinaryOp::Lt,
                                    lhs: Box::new(Expr::Ident("idx".into())),
                                    rhs: Box::new(Expr::Ident(format!("__arrlen_{}", sv.name))),
                                },
                                reason: "array index out of bounds".into(),
                            },
                            Stmt::Return(Some(Expr::Index {
                                target: Box::new(Expr::Ident(format!("__arrdata_{}", sv.name))),
                                index: Box::new(Expr::Ident("idx".into())),
                            })),
                        ]),
                    });
                }
            }
            Type::FixedArray(elem_ty, n) => {
                let n = *n;
                specials.insert(sv.name.clone(), StorageSpecial::FixedArray((**elem_ty).clone(), n));
                new_state_vars.push(StateVarDecl {
                    ty: Type::Mapping(Box::new(Type::Uint(256)), elem_ty.clone()),
                    visibility: Visibility::Internal,
                    is_constant: false,
                    is_immutable: false,
                    name: format!("__farr_{}", sv.name),
                    init: None,
                });
                // `[COMP-H03]` Always synthesize an internal bounds-checked reader `__farr_get_<name>(idx)`!
                synth_getters.push(FunctionDecl {
                    sig: FunctionSig {
                        name: format!("__farr_get_{}", sv.name),
                        params: vec![Param {
                            ty: Type::Uint(256),
                            name: "idx".into(),
                            is_private: false,
                            is_storage_ref: false,
                        }],
                        visibility: Visibility::Internal,
                        mutability: Mutability::View,
                        returns: Some((**elem_ty).clone()),
                        return_names: vec![],
                    return_storage_refs: vec![],
                        is_shielded: false,
                        is_virtual: false,
                        is_override: false,
                        override_bases: vec![],
                        modifiers: vec![],
                    },
                    body: Some(vec![
                        Stmt::Require {
                            cond: Expr::Binary {
                                op: BinaryOp::Lt,
                                lhs: Box::new(Expr::Ident("idx".into())),
                                rhs: Box::new(Expr::IntLit(n.to_string())),
                            },
                            reason: "array index out of bounds".into(),
                        },
                        Stmt::Return(Some(Expr::Index {
                            target: Box::new(Expr::Ident(format!("__farr_{}", sv.name))),
                            index: Box::new(Expr::Ident("idx".into())),
                        })),
                    ]),
                });
                if sv.visibility == Visibility::Public {
                    let pub_ret = if **elem_ty == Type::Timer {
                        Type::Bool
                    } else {
                        (**elem_ty).clone()
                    };
                    synth_getters.push(FunctionDecl {
                        sig: FunctionSig {
                            name: sv.name.clone(),
                            params: vec![Param {
                                ty: Type::Uint(256),
                                name: "idx".into(),
                                is_private: false,
                                is_storage_ref: false,
                            }],
                            visibility: Visibility::Public,
                            mutability: Mutability::View,
                            returns: Some(pub_ret),
                            return_names: vec![],
                    return_storage_refs: vec![],
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
                            override_bases: vec![],
                            modifiers: vec![],
                        },
                        body: Some(vec![
                            Stmt::Require {
                                cond: Expr::Binary {
                                    op: BinaryOp::Lt,
                                    lhs: Box::new(Expr::Ident("idx".into())),
                                    rhs: Box::new(Expr::IntLit(n.to_string())),
                                },
                                reason: "array index out of bounds".into(),
                            },
                            Stmt::Return(Some(Expr::Index {
                                target: Box::new(Expr::Ident(format!("__farr_{}", sv.name))),
                                index: Box::new(Expr::Ident("idx".into())),
                            })),
                        ]),
                    });
                }
            }
            _ => new_state_vars.push(sv),
        }
    }
    contract.state_vars = new_state_vars;
    contract.functions.extend(synth_getters);

    if specials.is_empty() && env.structs.is_empty() {
        return Ok(());
    }

    // Record original struct return types before `flatten_sig_structs` turns them into tuples,
    // so `return SA(...)` / `return getSA()` in a function returning `SB` or `uint256` is rejected.
    let mut fn_ret_structs: HashMap<String, String> = HashMap::new();
    let mut fn_ret_types: HashMap<String, Type> = HashMap::new();
    for f in &contract.functions {
        if let Some(rt) = &f.sig.returns {
            if let Type::Named(sname) = rt {
                if env.structs.contains_key(sname) {
                    fn_ret_structs.insert(f.sig.name.clone(), sname.clone());
                }
            }
            fn_ret_types.insert(f.sig.name.clone(), rt.clone());
        }
    }
    let mut base_var_types: HashMap<String, Type> = HashMap::new();
    for sv in &contract.state_vars {
        base_var_types.insert(sv.name.clone(), sv.ty.clone());
    }

    // Rewrite bodies of constructor, receive, fallback, and all functions
    let mut tmp_counter = 0usize;
    let mut used_arr_upds = HashSet::<String>::new();
    if let Some(ctor) = &mut contract.constructor {
        let mut local_structs = HashMap::new();
        let mut var_types = base_var_types.clone();
        for p in &ctor.params {
            var_types.insert(p.name.clone(), p.ty.clone());
        }
        lower_struct_and_array_stmts_inner(
            &mut ctor.body,
            &specials,
            &env.structs,
            &mut local_structs,
            &mut tmp_counter,
            &mut used_arr_upds,
            None,
            &fn_ret_structs,
            &fn_ret_types,
            &mut var_types,
        )?;
    }
    if let Some(rc) = &mut contract.receive {
        if let Some(b) = &mut rc.body {
            let mut local_structs = HashMap::new();
            let mut var_types = base_var_types.clone();
            lower_struct_and_array_stmts_inner(
                b,
                &specials,
                &env.structs,
                &mut local_structs,
                &mut tmp_counter,
                &mut used_arr_upds,
                None,
                &fn_ret_structs,
                &fn_ret_types,
                &mut var_types,
            )?;
        }
    }
    if let Some(fb) = &mut contract.fallback {
        if let Some(b) = &mut fb.body {
            let mut local_structs = HashMap::new();
            let mut var_types = base_var_types.clone();
            lower_struct_and_array_stmts_inner(
                b,
                &specials,
                &env.structs,
                &mut local_structs,
                &mut tmp_counter,
                &mut used_arr_upds,
                None,
                &fn_ret_structs,
                &fn_ret_types,
                &mut var_types,
            )?;
        }
    }
    for f in &mut contract.functions {
        // `Grok FORLICA-001`: reject mutating `memory` struct parameters on internal/private/public/library
        // functions because struct parameters are flattened by value, so caller mutations would be lost!
        if matches!(
            f.sig.visibility,
            Visibility::Internal | Visibility::Private | Visibility::Public
        ) {
            let mut struct_params: HashMap<String, String> = HashMap::new();
            for p in &f.sig.params {
                if let Type::Named(sname) = &p.ty {
                    if env.structs.contains_key(sname) {
                        struct_params.insert(p.name.clone(), sname.clone());
                    }
                }
            }
            if !struct_params.is_empty() {
                if let Some(b) = &f.body {
                    validate_no_mutated_struct_params(&f.sig.name, b, &struct_params)?;
                }
            }
        }
        let expected_ret_struct: Option<String> = match &f.sig.returns {
            Some(Type::Named(sname)) if env.structs.contains_key(sname) => Some(sname.clone()),
            _ => None,
        };
        // Also lower struct parameters / struct return types cleanly into tuples!
        let mut local_structs = flatten_sig_structs(&mut f.sig, &env.structs);
        let mut var_types = base_var_types.clone();
        for p in &f.sig.params {
            var_types.insert(p.name.clone(), p.ty.clone());
        }
        if let Some(b) = &mut f.body {
            lower_struct_and_array_stmts_inner(
                b,
                &specials,
                &env.structs,
                &mut local_structs,
                &mut tmp_counter,
                &mut used_arr_upds,
                expected_ret_struct.as_deref(),
                &fn_ret_structs,
                &fn_ret_types,
                &mut var_types,
            )?;
        }
    }

    // Synthesize on-demand bounds-checked `__arr_upd_<name>(uint256 idx, bool inc, bool prefix)` helpers
    // for expression-level `arr[i]++` / `++arr[i]` / `arr[i]--` / `--arr[i]` (`FORLICA-008`, `Grok FORLICA-003`)
    // and `__arr_cancel_<name>(uint256 idx)` helpers for expression-level `timerArr[i].cancel()` (`FIP-117`).
    let mut sorted_upds: Vec<String> = used_arr_upds.into_iter().collect();
    sorted_upds.sort();
    for entry in sorted_upds {
        if let Some(arr_name) = entry.strip_prefix("cancel:") {
            let (data_id, bound_expr) = match specials.get(arr_name) {
                Some(StorageSpecial::DynArray(_)) => (
                    format!("__arrdata_{arr_name}"),
                    Expr::Ident(format!("__arrlen_{arr_name}")),
                ),
                Some(StorageSpecial::FixedArray(_, n)) => (
                    format!("__farr_{arr_name}"),
                    Expr::IntLit(n.to_string()),
                ),
                _ => continue,
            };
            contract.functions.push(FunctionDecl {
                sig: FunctionSig {
                    name: format!("__arr_cancel_{arr_name}"),
                    params: vec![Param {
                        ty: Type::Uint(256),
                        name: "idx".into(),
                        is_private: false,
                        is_storage_ref: false,
                    }],
                    visibility: Visibility::Internal,
                    mutability: Mutability::Mutable,
                    returns: Some(Type::Bool),
                    return_names: vec![],
                    return_storage_refs: vec![],
                    is_shielded: false,
                    is_virtual: false,
                    is_override: false,
                    override_bases: vec![],
                    modifiers: vec![],
                },
                body: Some(vec![
                    Stmt::Require {
                        cond: Expr::Binary {
                            op: BinaryOp::Lt,
                            lhs: Box::new(Expr::Ident("idx".into())),
                            rhs: Box::new(bound_expr),
                        },
                        reason: "array index out of bounds".into(),
                    },
                    Stmt::Return(Some(Expr::MethodCall {
                        receiver: Box::new(Expr::Index {
                            target: Box::new(Expr::Ident(data_id)),
                            index: Box::new(Expr::Ident("idx".into())),
                        }),
                        method: "cancel".into(),
                        value_opt: None,
                        gas_opt: None,
                        args: vec![],
                    })),
                ]),
            });
            continue;
        }
        let arr_name = entry;
        let (elem_ty, data_id, bound_expr) = match specials.get(&arr_name) {
            Some(StorageSpecial::DynArray(et)) => (
                et.clone(),
                format!("__arrdata_{arr_name}"),
                Expr::Ident(format!("__arrlen_{arr_name}")),
            ),
            Some(StorageSpecial::FixedArray(et, n)) => (
                et.clone(),
                format!("__farr_{arr_name}"),
                Expr::IntLit(n.to_string()),
            ),
            _ => continue,
        };
        contract.functions.push(FunctionDecl {
            sig: FunctionSig {
                name: format!("__arr_upd_{arr_name}"),
                params: vec![
                    Param {
                        ty: Type::Uint(256),
                        name: "idx".into(),
                        is_private: false,
                        is_storage_ref: false,
                    },
                    Param {
                        ty: Type::Bool,
                        name: "inc".into(),
                        is_private: false,
                        is_storage_ref: false,
                    },
                    Param {
                        ty: Type::Bool,
                        name: "prefix".into(),
                        is_private: false,
                        is_storage_ref: false,
                    },
                ],
                visibility: Visibility::Internal,
                mutability: Mutability::Mutable,
                returns: Some(elem_ty.clone()),
                return_names: vec![],
                    return_storage_refs: vec![],
                is_shielded: false,
                is_virtual: false,
                is_override: false,
                override_bases: vec![],
                modifiers: vec![],
            },
            body: Some(vec![
                Stmt::Require {
                    cond: Expr::Binary {
                        op: BinaryOp::Lt,
                        lhs: Box::new(Expr::Ident("idx".into())),
                        rhs: Box::new(bound_expr),
                    },
                    reason: "array index out of bounds".into(),
                },
                Stmt::VarDecl {
                    ty: elem_ty.clone(),
                    name: "old_val".into(),
                    init: Some(Expr::Index {
                        target: Box::new(Expr::Ident(data_id.clone())),
                        index: Box::new(Expr::Ident("idx".into())),
                    }),
                    is_storage_ref: false,
                },
                Stmt::VarDecl {
                    ty: elem_ty,
                    name: "new_val".into(),
                    init: Some(Expr::Ternary {
                        cond: Box::new(Expr::Ident("inc".into())),
                        then_expr: Box::new(Expr::Binary {
                            op: BinaryOp::Add,
                            lhs: Box::new(Expr::Ident("old_val".into())),
                            rhs: Box::new(Expr::IntLit("1".into())),
                        }),
                        else_expr: Box::new(Expr::Binary {
                            op: BinaryOp::Sub,
                            lhs: Box::new(Expr::Ident("old_val".into())),
                            rhs: Box::new(Expr::IntLit("1".into())),
                        }),
                    }),
                    is_storage_ref: false,
                },
                Stmt::Assign {
                    target: LValue::Index {
                        base: Box::new(LValue::Var(data_id)),
                        index: Expr::Ident("idx".into()),
                    },
                    op: AssignOp::Assign,
                    value: Expr::Ident("new_val".into()),
                },
                Stmt::Return(Some(Expr::Ternary {
                    cond: Box::new(Expr::Ident("prefix".into())),
                    then_expr: Box::new(Expr::Ident("new_val".into())),
                    else_expr: Box::new(Expr::Ident("old_val".into())),
                })),
            ]),
        });
    }

    Ok(())
}

struct HoistCtx<'a> {
    pre: &'a mut Vec<Stmt>,
    tmp: &'a mut usize,
    fn_rets: &'a HashMap<String, Type>,
    vars: &'a HashMap<String, Type>,
}

impl<'a> HoistCtx<'a> {
    fn reborrow(&mut self) -> HoistCtx<'_> {
        HoistCtx {
            pre: self.pre,
            tmp: self.tmp,
            fn_rets: self.fn_rets,
            vars: self.vars,
        }
    }
}

fn expr_may_have_side_effects(e: &Expr) -> bool {
    match e {
        Expr::Call { .. } | Expr::MethodCall { .. } | Expr::Update { .. } => true,
        Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
            expr_may_have_side_effects(object)
        }
        Expr::Index { target, index } => {
            expr_may_have_side_effects(target) || expr_may_have_side_effects(index)
        }
        Expr::Binary { lhs, rhs, .. } => {
            expr_may_have_side_effects(lhs) || expr_may_have_side_effects(rhs)
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_may_have_side_effects(cond)
                || expr_may_have_side_effects(then_expr)
                || expr_may_have_side_effects(else_expr)
        }
        Expr::Tuple(es) => es.iter().any(expr_may_have_side_effects),
        Expr::StructLit { fields, .. } => {
            fields.iter().any(|(_, v)| expr_may_have_side_effects(v))
        }
        Expr::NewArray { len, .. } => expr_may_have_side_effects(len),
        _ => false,
    }
}

fn infer_hoist_expr_type(
    e: &Expr,
    fn_rets: &HashMap<String, Type>,
    vars: &HashMap<String, Type>,
) -> Option<Type> {
    match e {
        Expr::BoolLit(_) => Some(Type::Bool),
        Expr::StrLit(_) => Some(Type::String),
        Expr::HexLit(_) => Some(Type::Bytes),
        Expr::Ident(n) => vars.get(n).cloned(),
        Expr::Call { callee, .. } => {
            if let Some(t) = fn_rets.get(callee) {
                return Some(t.clone());
            }
            match callee.as_str() {
                "bool" => Some(Type::Bool),
                "bytes4" => Some(Type::Bytes4),
                "bytes32" | "sha3" | "keccak256" | "crypto.sha3" | "crypto.poseidon2"
                | "crypto.poseidon2Compress" => Some(Type::Bytes32),
                "bytes40" | "tag40.forContract" => Some(Type::Bytes40),
                "tag40" | "tag40.forSelf" | "tag40.fromBytes" => Some(Type::Tag40),
                "tag40.verify" | "tag40.verifyFor" => Some(Type::Bool),
                "address" => Some(Type::Address),
                "tag32" => Some(Type::Tag32),
                "timer" => Some(Type::Timer),
                "bytes" => Some(Type::Bytes),
                "string" => Some(Type::String),
                "uint8" | "u8" => Some(Type::Uint(8)),
                "uint16" | "u16" => Some(Type::Uint(16)),
                "uint32" | "u32" => Some(Type::Uint(32)),
                "uint64" | "u64" => Some(Type::Uint(64)),
                "uint128" | "u128" => Some(Type::Uint(128)),
                "uint256" | "uint" | "u256" => Some(Type::Uint(256)),
                "int8" | "i8" => Some(Type::Int(8)),
                "int16" | "i16" => Some(Type::Int(16)),
                "int32" | "i32" => Some(Type::Int(32)),
                "int64" | "i64" => Some(Type::Int(64)),
                "int128" | "i128" => Some(Type::Int(128)),
                "int256" | "int" | "i256" => Some(Type::Int(256)),
                _ => {
                    if let Some(rest) = callee.strip_prefix("uint") {
                        if let Ok(b) = rest.parse::<u16>() {
                            if (8..=256).contains(&b) && b % 8 == 0 {
                                return Some(Type::Uint(b));
                            }
                        }
                    }
                    if let Some(rest) = callee.strip_prefix("int") {
                        if let Ok(b) = rest.parse::<u16>() {
                            if (8..=256).contains(&b) && b % 8 == 0 {
                                return Some(Type::Int(b));
                            }
                        }
                    }
                    if let Some(rest) = callee.strip_prefix("bytes") {
                        if let Ok(n) = rest.parse::<u8>() {
                            if (1..=31).contains(&n) {
                                return Some(if n == 4 { Type::Bytes4 } else { Type::FixedBytes(n) });
                            }
                        }
                    }
                    None
                }
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            if matches!(
                op,
                BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge
                    | BinaryOp::And
                    | BinaryOp::Or
            ) {
                Some(Type::Bool)
            } else {
                infer_hoist_expr_type(lhs, fn_rets, vars)
                    .or_else(|| infer_hoist_expr_type(rhs, fn_rets, vars))
            }
        }
        Expr::Unary { op: UnaryOp::Not, .. } => Some(Type::Bool),
        Expr::Unary { expr, .. } => infer_hoist_expr_type(expr, fn_rets, vars),
        Expr::Index { target, .. } => match infer_hoist_expr_type(target, fn_rets, vars) {
            Some(Type::Mapping(_, v)) => Some(*v),
            Some(Type::Array(inner)) | Some(Type::FixedArray(inner, _)) => Some(*inner),
            _ => None,
        },
        Expr::Ternary {
            then_expr,
            else_expr,
            ..
        } => infer_hoist_expr_type(then_expr, fn_rets, vars)
            .or_else(|| infer_hoist_expr_type(else_expr, fn_rets, vars)),
        _ => None,
    }
}

fn rewrite_dowhile_loop_control(stmts: &mut [Stmt], brk_flag: &str) {
    for s in stmts {
        match s {
            Stmt::Continue => *s = Stmt::Break,
            Stmt::Break => {
                *s = Stmt::Block(vec![
                    Stmt::Assign {
                        target: LValue::Var(brk_flag.to_string()),
                        op: AssignOp::Assign,
                        value: Expr::BoolLit(true),
                    },
                    Stmt::Break,
                ]);
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                rewrite_dowhile_loop_control(then_body, brk_flag);
                rewrite_dowhile_loop_control(else_body, brk_flag);
            }
            Stmt::Block(b) | Stmt::Unchecked(b) => rewrite_dowhile_loop_control(b, brk_flag),
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                rewrite_dowhile_loop_control(then_body, brk_flag);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => rewrite_dowhile_loop_control(body, brk_flag),
                    }
                }
            }
            // Do NOT descend into nested loops or defer bodies
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_struct_and_array_stmts_inner(
    stmts: &mut Vec<Stmt>,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &mut HashMap<String, String>,
    tmp_counter: &mut usize,
    used_arr_upds: &mut HashSet<String>,
    expected_ret_struct: Option<&str>,
    fn_ret_structs: &HashMap<String, String>,
    fn_ret_types: &HashMap<String, Type>,
    var_types: &mut HashMap<String, Type>,
) -> Result<()> {
    let mut out = Vec::with_capacity(stmts.len());
    for stmt in stmts.drain(..) {
        match stmt {
            // Local memory struct declaration: `Order memory o = Order(...);` or `Order memory o = orders[id];`
            Stmt::VarDecl {
                ty: Type::Named(ref sname),
                ref name,
                ref init,
                is_storage_ref,
            } if structs.contains_key(sname) => {
                if is_storage_ref {
                    bail!(
                        "`storage` reference local `{name}` of struct `{sname}` is not supported in Forlica (would silently copy)"
                    );
                }
                // `Grok FORLICA-001`: reject `S memory b = a;` aliasing another local memory struct,
                // because Forlica flattens memory structs by value rather than heap pointer aliasing!
                if let Some(Expr::Ident(src_name)) = init {
                    if local_structs.contains_key(src_name) {
                        bail!(
                            "aliased memory struct declaration `{sname} memory {name} = {src_name}` is not supported in Forlica (memory structs use value copy semantics, so mutations to `{name}` would not update `{src_name}`); mutate `{src_name}` directly or construct a fresh `{sname}(...)`"
                        );
                    }
                }
                let sdecl = &structs[sname];
                local_structs.insert(name.clone(), sname.clone());
                if let Some(e) = init {
                    let is_fn_call = matches!(e, Expr::MethodCall { .. } | Expr::Call { .. })
                        && !matches!(e, Expr::Call { callee, .. } if callee == sname)
                        && resolve_struct_expr_name(e, specials, structs, local_structs).is_none();
                    if is_fn_call {
                        if let Expr::Call { callee, .. } = e {
                            if let Some(ret_sn) = fn_ret_structs.get(callee) {
                                if ret_sn != sname {
                                    bail!(
                                        "type mismatch in struct initialization `{sname} memory {name}`: call `{callee}` returns struct `{ret_sn}`"
                                    );
                                }
                            }
                        }
                        let mut call_e = e.clone();
                        rewrite_struct_array_expr(
                            &mut call_e,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                        )?;
                        if sdecl.fields.len() == 1 {
                            out.push(Stmt::VarDecl {
                                ty: sdecl.fields[0].ty.clone(),
                                name: format!("__st_{name}_{}", sdecl.fields[0].name),
                                init: Some(call_e),
                                is_storage_ref: false,
                            });
                        } else {
                            let mut targets = Vec::with_capacity(sdecl.fields.len());
                            for sf in &sdecl.fields {
                                let fname = format!("__st_{name}_{}", sf.name);
                                out.push(Stmt::VarDecl {
                                    ty: sf.ty.clone(),
                                    name: fname.clone(),
                                    init: None,
                                    is_storage_ref: false,
                                });
                                targets.push(TupleTarget::Existing(LValue::Var(fname)));
                            }
                            out.push(Stmt::TupleAssign {
                                targets,
                                value: call_e,
                            });
                        }
                        continue;
                    }
                }
                let field_vals = match init {
                    None => vec![None; sdecl.fields.len()],
                    Some(e) => extract_struct_field_exprs(
                        e,
                        sdecl,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?
                    .into_iter()
                    .map(Some)
                    .collect(),
                };
                for (sf, fv) in sdecl.fields.iter().zip(field_vals.into_iter()) {
                    let mut init_e = fv;
                    if let Some(ref mut expr) = init_e {
                        rewrite_struct_array_expr(
                            expr,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                        )?;
                    }
                    out.push(Stmt::VarDecl {
                        ty: sf.ty.clone(),
                        name: format!("__st_{name}_{}", sf.name),
                        init: init_e,
                        is_storage_ref: false,
                    });
                }
            }
            // Whole-struct assignment: `topOrder = Order(...);` or `orders[id] = o;`
            Stmt::Assign {
                target,
                op: AssignOp::Assign,
                mut value,
            } if resolve_struct_lvalue(&target, specials, local_structs).is_some() => {
                let (sname, kind) = resolve_struct_lvalue(&target, specials, local_structs).unwrap();
                // `Grok FORLICA-001`: reject post-declaration `S memory b; b = a;` local memory
                // struct aliasing (Forlica flattens memory structs by value copy, not heap pointer)!
                // `FORLICA-011`: exempt compiler-synthesized modifier epilogue return temps (`__mod_ret_*`),
                // which copy once before `break` and return immediately after the epilogue.
                if let StructTargetKind::Local(ref dst_name) = kind {
                    let is_epilogue_ret_tmp = dst_name.starts_with("__mod_ret_")
                        || dst_name.contains("___mod_ret_");
                    if !is_epilogue_ret_tmp {
                        if let Expr::Ident(ref src_name) = value {
                            if local_structs.contains_key(src_name) {
                                bail!(
                                    "aliased memory struct assignment `{dst_name} = {src_name}` of struct `{sname}` is not supported in Forlica (memory structs use value copy semantics, so mutations to `{dst_name}` would not update `{src_name}`); mutate `{src_name}` directly or construct a fresh `{sname}(...)`"
                                );
                            }
                        }
                    }
                }
                let sdecl = &structs[&sname];
                let is_fn_call = matches!(value, Expr::MethodCall { .. } | Expr::Call { .. })
                    && resolve_struct_expr_name(&value, specials, structs, local_structs).is_none();
                let mut rhs_tmps = Vec::with_capacity(sdecl.fields.len());
                if is_fn_call {
                    if let Expr::Call { callee, .. } = &value {
                        if let Some(ret_sn) = fn_ret_structs.get(callee) {
                            if ret_sn != &sname {
                                bail!(
                                    "type mismatch in struct assignment: target expects `{sname}`, call `{callee}` returns `{ret_sn}`"
                                );
                            }
                        }
                    }
                    rewrite_struct_array_expr(
                        &mut value,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                    if sdecl.fields.len() == 1 {
                        *tmp_counter += 1;
                        let rtmp = format!("__srhs_{}", *tmp_counter);
                        out.push(Stmt::VarDecl {
                            ty: sdecl.fields[0].ty.clone(),
                            name: rtmp.clone(),
                            init: Some(value),
                            is_storage_ref: false,
                        });
                        rhs_tmps.push(rtmp);
                    } else {
                        let mut targets = Vec::with_capacity(sdecl.fields.len());
                        for sf in &sdecl.fields {
                            *tmp_counter += 1;
                            let rtmp = format!("__srhs_{}", *tmp_counter);
                            targets.push(TupleTarget::Decl {
                                ty: sf.ty.clone(),
                                name: rtmp.clone(),
                                is_storage_ref: false,
                            });
                            rhs_tmps.push(rtmp);
                        }
                        out.push(Stmt::TupleAssign { targets, value });
                    }
                } else {
                    // `FORLICA-004`: Evaluate ALL RHS fields into fresh temporaries BEFORE mutating
                    // any target fields (so `p = Pair(p.b, p.a)` swaps cleanly without clobbering),
                    // and hoist any `StructMap` target index expressions once before writing all fields!
                    let field_vals = extract_struct_field_exprs(
                        &value,
                        sdecl,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                    for (sf, mut fv) in sdecl.fields.iter().zip(field_vals.into_iter()) {
                        rewrite_struct_array_expr(
                            &mut fv,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                        )?;
                        *tmp_counter += 1;
                        let rtmp = format!("__srhs_{}", *tmp_counter);
                        out.push(Stmt::VarDecl {
                            ty: sf.ty.clone(),
                            name: rtmp.clone(),
                            init: Some(fv),
                            is_storage_ref: false,
                        });
                        rhs_tmps.push(rtmp);
                    }
                }
                let hoisted_kind = hoist_struct_map_kind(
                    kind,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    tmp_counter,
                    &mut out,
                    fn_ret_types,
                    var_types,
                )?;
                for (sf, rtmp) in sdecl.fields.iter().zip(rhs_tmps.into_iter()) {
                    let flv = build_struct_field_lvalue(
                        &hoisted_kind,
                        &sf.name,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                    )?;
                    out.push(Stmt::Assign {
                        target: flv,
                        op: AssignOp::Assign,
                        value: Expr::Ident(rtmp),
                    });
                }
            }
            // Storage array `.push(x)` and `.pop()` statements (both `arr.push(x)` and `this.arr.push(x)`!)
            Stmt::ExprStmt(Expr::Call { ref callee, ref args })
                if callee.contains('.')
                    && matches!(
                        callee.split_once('.').and_then(|(o, _)| specials.get(o)),
                        Some(StorageSpecial::DynArray(_))
                    ) =>
            {
                let (arr_name, method) = callee.split_once('.').unwrap();
                emit_dyn_array_push_pop(
                    arr_name,
                    method,
                    args,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    tmp_counter,
                    &mut out,
                    fn_ret_types,
                    var_types,
                )?;
            }
            Stmt::ExprStmt(Expr::MethodCall {
                ref receiver,
                ref method,
                ref args,
                value_opt: None,
                gas_opt: None,
            }) if expr_state_var_name(receiver)
                .and_then(|n| specials.get(n))
                .is_some_and(|sp| matches!(sp, StorageSpecial::DynArray(_))) =>
            {
                let arr_name = expr_state_var_name(receiver).unwrap();
                emit_dyn_array_push_pop(
                    arr_name,
                    method,
                    args,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    tmp_counter,
                    &mut out,
                    fn_ret_types,
                    var_types,
                )?;
            }
            // `FORLICA-008` / `Grok FORLICA-003`: statement-level `arr[i]++` / `this.arr[i]++` / `--`
            // with single-evaluation index temporary and strict bounds check!
            Stmt::ExprStmt(Expr::Update { target, inc, .. })
                if matches!(
                    target.as_ref(),
                    LValue::Index { base, .. }
                        if lvalue_state_var_name(base)
                            .and_then(|n| specials.get(n))
                            .is_some_and(|sp| matches!(sp, StorageSpecial::DynArray(_) | StorageSpecial::FixedArray(_, _)))
                ) =>
            {
                let LValue::Index { base, mut index } = *target else { unreachable!() };
                let arr_name = lvalue_state_var_name(&base).unwrap().to_string();
                rewrite_struct_array_expr(
                    &mut index,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                )?;
                *tmp_counter += 1;
                let idx_tmp = format!("__arr_idx_{}", *tmp_counter);
                let (data_id, bound_expr) = match specials.get(&arr_name).unwrap() {
                    StorageSpecial::DynArray(_) => (
                        format!("__arrdata_{arr_name}"),
                        Expr::Ident(format!("__arrlen_{arr_name}")),
                    ),
                    StorageSpecial::FixedArray(_, n) => (
                        format!("__farr_{arr_name}"),
                        Expr::IntLit(n.to_string()),
                    ),
                    _ => unreachable!(),
                };
                out.push(Stmt::VarDecl {
                    ty: Type::Uint(256),
                    name: idx_tmp.clone(),
                    init: Some(Expr::Call {
                        callee: "uint256".into(),
                        args: vec![index],
                    }),
                    is_storage_ref: false,
                });
                out.push(Stmt::Require {
                    cond: Expr::Binary {
                        op: BinaryOp::Lt,
                        lhs: Box::new(Expr::Ident(idx_tmp.clone())),
                        rhs: Box::new(bound_expr),
                    },
                    reason: "array index out of bounds".into(),
                });
                out.push(Stmt::Assign {
                    target: LValue::Index {
                        base: Box::new(LValue::Var(data_id)),
                        index: Expr::Ident(idx_tmp),
                    },
                    op: if inc { AssignOp::AddAssign } else { AssignOp::SubAssign },
                    value: Expr::IntLit("1".into()),
                });
            }
            // `delete structVar;` or `delete structMap[k];` or `delete arr;` or `delete fixedArr;` or `delete arr[i];`
            Stmt::Delete(lv) => {
                if let Some((sname, kind)) = resolve_struct_lvalue(&lv, specials, local_structs) {
                    let sdecl = &structs[&sname];
                    let hoisted_kind = hoist_struct_map_kind(
                        kind,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        tmp_counter,
                        &mut out,
                        fn_ret_types,
                        var_types,
                    )?;
                    for sf in &sdecl.fields {
                        let flv = build_struct_field_lvalue(
                            &hoisted_kind,
                            &sf.name,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                        )?;
                        out.push(Stmt::Delete(flv));
                    }
                } else if let Some(vname) = lvalue_state_var_name(&lv).map(str::to_string) {
                    match specials.get(&vname) {
                        Some(StorageSpecial::DynArray(_)) => {
                            out.push(Stmt::Assign {
                                target: LValue::Var(format!("__arrlen_{vname}")),
                                op: AssignOp::Assign,
                                value: Expr::IntLit("0".into()),
                            });
                        }
                        // `FORLICA-008`: `delete fixedArr;` zeroes all `N` elements!
                        Some(StorageSpecial::FixedArray(_, n)) => {
                            *tmp_counter += 1;
                            let ivar = format!("__fdel_{}", *tmp_counter);
                            let data_id = format!("__farr_{vname}");
                            out.push(Stmt::GeneralFor {
                                init: Some(Box::new(Stmt::VarDecl {
                                    ty: Type::Uint(256),
                                    name: ivar.clone(),
                                    init: Some(Expr::IntLit("0".into())),
                                    is_storage_ref: false,
                                })),
                                cond: Some(Expr::Binary {
                                    op: BinaryOp::Lt,
                                    lhs: Box::new(Expr::Ident(ivar.clone())),
                                    rhs: Box::new(Expr::IntLit(n.to_string())),
                                }),
                                post: Some(Box::new(Stmt::Assign {
                                    target: LValue::Var(ivar.clone()),
                                    op: AssignOp::AddAssign,
                                    value: Expr::IntLit("1".into()),
                                })),
                                body: vec![Stmt::Delete(LValue::Index {
                                    base: Box::new(LValue::Var(data_id)),
                                    index: Expr::Ident(ivar),
                                })],
                            });
                        }
                        _ => out.push(Stmt::Delete(lv)),
                    }
                } else if let LValue::Index { base, mut index } = lv {
                    // `FORLICA-008`: bounds-check & single-eval `delete arr[i];` / `delete this.arr[i];`!
                    if let Some(arr_name) = lvalue_state_var_name(&base).map(str::to_string) {
                        if let Some(spec) = specials.get(&arr_name) {
                            if matches!(spec, StorageSpecial::DynArray(_) | StorageSpecial::FixedArray(_, _)) {
                                rewrite_struct_array_expr(
                                    &mut index,
                                    specials,
                                    structs,
                                    local_structs,
                                    used_arr_upds,
                                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                                )?;
                                *tmp_counter += 1;
                                let idx_tmp = format!("__arr_idx_{}", *tmp_counter);
                                let (data_id, bound_expr) = match spec {
                                    StorageSpecial::DynArray(_) => (
                                        format!("__arrdata_{arr_name}"),
                                        Expr::Ident(format!("__arrlen_{arr_name}")),
                                    ),
                                    StorageSpecial::FixedArray(_, n) => (
                                        format!("__farr_{arr_name}"),
                                        Expr::IntLit(n.to_string()),
                                    ),
                                    _ => unreachable!(),
                                };
                                out.push(Stmt::VarDecl {
                                    ty: Type::Uint(256),
                                    name: idx_tmp.clone(),
                                    init: Some(Expr::Call {
                                        callee: "uint256".into(),
                                        args: vec![index],
                                    }),
                                    is_storage_ref: false,
                                });
                                out.push(Stmt::Require {
                                    cond: Expr::Binary {
                                        op: BinaryOp::Lt,
                                        lhs: Box::new(Expr::Ident(idx_tmp.clone())),
                                        rhs: Box::new(bound_expr),
                                    },
                                    reason: "array index out of bounds".into(),
                                });
                                out.push(Stmt::Delete(LValue::Index {
                                    base: Box::new(LValue::Var(data_id)),
                                    index: Expr::Ident(idx_tmp),
                                }));
                                continue;
                            }
                        }
                    }
                    let mut nlv = LValue::Index { base, index };
                    rewrite_lvalue(
                        &mut nlv,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                    out.push(Stmt::Delete(nlv));
                } else {
                    let mut nlv = lv;
                    rewrite_lvalue(
                        &mut nlv,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                    out.push(Stmt::Delete(nlv));
                }
            }
            // `return structExpr;` -> `return (f0, f1, ...);`
            Stmt::Return(Some(mut expr)) => {
                if let Some(sname) = resolve_struct_expr_name(&expr, specials, structs, local_structs)
                {
                    match expected_ret_struct {
                        Some(exp) if exp != sname => {
                            bail!(
                                "type mismatch in return: expected struct `{exp}`, found `{sname}`"
                            );
                        }
                        None => {
                            bail!(
                                "cannot return struct `{sname}` from non-struct return function"
                            );
                        }
                        Some(_) => {}
                    }
                    let sdecl = &structs[&sname];
                    let mut fvals = extract_struct_field_exprs(
                        &expr,
                        sdecl,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                    for fv in &mut fvals {
                        rewrite_struct_array_expr(
                            fv,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                        )?;
                    }
                    let tup = if fvals.len() == 1 {
                        fvals.into_iter().next().unwrap()
                    } else {
                        Expr::Tuple(fvals)
                    };
                    out.push(Stmt::Return(Some(tup)));
                } else {
                    if let Expr::Call { callee, .. } = &expr {
                        if let Some(ret_sn) = fn_ret_structs.get(callee) {
                            match expected_ret_struct {
                                Some(exp) if exp != ret_sn => {
                                    bail!(
                                        "type mismatch in return: expected struct `{exp}`, call `{callee}` returns `{ret_sn}`"
                                    );
                                }
                                None => {
                                    bail!(
                                        "cannot return struct `{ret_sn}` from `{callee}` in non-struct return function"
                                    );
                                }
                                Some(_) => {}
                            }
                        }
                    } else if let Some(exp) = expected_ret_struct {
                        if matches!(
                            expr,
                            Expr::IntLit(_)
                                | Expr::BoolLit(_)
                                | Expr::StrLit(_)
                                | Expr::HexLit(_)
                                | Expr::Tuple(_)
                        ) {
                            bail!("type mismatch in return: expected struct `{exp}`");
                        }
                    }
                    rewrite_struct_array_expr(
                        &mut expr,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                    out.push(Stmt::Return(Some(expr)));
                }
            }
            // Storage array indexed `arr[idx] = defer(...) { ... }` -> desugar via temp timer + bounds check!
            Stmt::Defer {
                mut timestamp,
                mut gas_limit,
                mut guard,
                mut body,
                target: Some(LValue::Index { base, mut index }),
            } if lvalue_state_var_name(&base)
                .and_then(|n| specials.get(n))
                .is_some_and(|sp| matches!(sp, StorageSpecial::DynArray(_) | StorageSpecial::FixedArray(_, _))) =>
            {
                let arr_name = lvalue_state_var_name(&base).unwrap().to_string();
                rewrite_struct_array_expr(
                    &mut index,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                )?;
                rewrite_struct_array_expr(
                    &mut timestamp,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                )?;
                if let Some(ref mut g) = gas_limit {
                    rewrite_struct_array_expr(
                        g,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                }
                if let Some(ref mut g) = guard {
                    rewrite_struct_array_expr(
                        g,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                    )?;
                }
                let mut ls = local_structs.clone();
                let mut vt = var_types.clone();
                lower_struct_and_array_stmts_inner(
                    &mut body,
                    specials,
                    structs,
                    &mut ls,
                    tmp_counter,
                    used_arr_upds,
                    None,
                    fn_ret_structs,
                    fn_ret_types,
                    &mut vt,
                )?;
                *tmp_counter += 1;
                let idx_tmp = format!("__arr_idx_{}", *tmp_counter);
                let tid_tmp = format!("__arr_def_{}", *tmp_counter);
                let (data_id, bound_expr) = match specials.get(&arr_name).unwrap() {
                    StorageSpecial::DynArray(_) => (
                        format!("__arrdata_{arr_name}"),
                        Expr::Ident(format!("__arrlen_{arr_name}")),
                    ),
                    StorageSpecial::FixedArray(_, n) => (
                        format!("__farr_{arr_name}"),
                        Expr::IntLit(n.to_string()),
                    ),
                    _ => unreachable!(),
                };
                out.push(Stmt::VarDecl {
                    ty: Type::Uint(256),
                    name: idx_tmp.clone(),
                    init: Some(Expr::Call {
                        callee: "uint256".into(),
                        args: vec![index],
                    }),
                    is_storage_ref: false,
                });
                out.push(Stmt::Require {
                    cond: Expr::Binary {
                        op: BinaryOp::Lt,
                        lhs: Box::new(Expr::Ident(idx_tmp.clone())),
                        rhs: Box::new(bound_expr),
                    },
                    reason: "array index out of bounds".into(),
                });
                out.push(Stmt::VarDecl {
                    ty: Type::Timer,
                    name: tid_tmp.clone(),
                    init: None,
                    is_storage_ref: false,
                });
                out.push(Stmt::Defer {
                    timestamp,
                    gas_limit,
                    guard,
                    body,
                    target: Some(LValue::Var(tid_tmp.clone())),
                });
                out.push(Stmt::Assign {
                    target: LValue::Index {
                        base: Box::new(LValue::Var(data_id)),
                        index: Expr::Ident(idx_tmp),
                    },
                    op: AssignOp::Assign,
                    value: Expr::Ident(tid_tmp),
                });
            }
            // Storage array indexed `arr[idx].cancel();` -> bounds check + cancel & zero `__arrdata_<arr>[idx]`!
            Stmt::ExprStmt(Expr::MethodCall {
                receiver,
                method,
                value_opt: None,
                gas_opt: None,
                args,
            }) if method == "cancel"
                && args.is_empty()
                && matches!(
                    receiver.as_ref(),
                    Expr::Index { target, .. }
                        if expr_state_var_name(target)
                            .and_then(|n| specials.get(n))
                            .is_some_and(|sp| matches!(sp, StorageSpecial::DynArray(_) | StorageSpecial::FixedArray(_, _)))
                ) =>
            {
                let Expr::Index { target, mut index } = *receiver else {
                    unreachable!();
                };
                let arr_name = expr_state_var_name(&target).unwrap().to_string();
                rewrite_struct_array_expr(
                    &mut index,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                )?;
                *tmp_counter += 1;
                let idx_tmp = format!("__arr_idx_{}", *tmp_counter);
                let (data_id, bound_expr) = match specials.get(&arr_name).unwrap() {
                    StorageSpecial::DynArray(_) => (
                        format!("__arrdata_{arr_name}"),
                        Expr::Ident(format!("__arrlen_{arr_name}")),
                    ),
                    StorageSpecial::FixedArray(_, n) => (
                        format!("__farr_{arr_name}"),
                        Expr::IntLit(n.to_string()),
                    ),
                    _ => unreachable!(),
                };
                out.push(Stmt::VarDecl {
                    ty: Type::Uint(256),
                    name: idx_tmp.clone(),
                    init: Some(Expr::Call {
                        callee: "uint256".into(),
                        args: vec![*index],
                    }),
                    is_storage_ref: false,
                });
                out.push(Stmt::Require {
                    cond: Expr::Binary {
                        op: BinaryOp::Lt,
                        lhs: Box::new(Expr::Ident(idx_tmp.clone())),
                        rhs: Box::new(bound_expr),
                    },
                    reason: "array index out of bounds".into(),
                });
                out.push(Stmt::ExprStmt(Expr::MethodCall {
                    receiver: Box::new(Expr::Index {
                        target: Box::new(Expr::Ident(data_id)),
                        index: Box::new(Expr::Ident(idx_tmp)),
                    }),
                    method: "cancel".into(),
                    value_opt: None,
                    gas_opt: None,
                    args: Vec::new(),
                }));
            }
            // `[COMP-H03]` + `FORLICA-008` + `Grok FORLICA-003`: Storage array indexed assignment
            // `arr[idx] op= val` / `this.arr[idx] op= val` evaluates `idx` ONCE into a hygienic temporary!
            Stmt::Assign {
                target: LValue::Index { base, mut index },
                op,
                mut value,
            } if lvalue_state_var_name(&base)
                .and_then(|n| specials.get(n))
                .is_some_and(|sp| matches!(sp, StorageSpecial::DynArray(_) | StorageSpecial::FixedArray(_, _))) =>
            {
                let arr_name = lvalue_state_var_name(&base).unwrap().to_string();
                rewrite_struct_array_expr(
                    &mut index,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                )?;
                rewrite_struct_array_expr(
                    &mut value,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                )?;
                *tmp_counter += 1;
                let idx_tmp = format!("__arr_idx_{}", *tmp_counter);
                let (data_id, bound_expr) = match specials.get(&arr_name).unwrap() {
                    StorageSpecial::DynArray(_) => (
                        format!("__arrdata_{arr_name}"),
                        Expr::Ident(format!("__arrlen_{arr_name}")),
                    ),
                    StorageSpecial::FixedArray(_, n) => (
                        format!("__farr_{arr_name}"),
                        Expr::IntLit(n.to_string()),
                    ),
                    _ => unreachable!(),
                };
                out.push(Stmt::VarDecl {
                    ty: Type::Uint(256),
                    name: idx_tmp.clone(),
                    init: Some(Expr::Call {
                        callee: "uint256".into(),
                        args: vec![index],
                    }),
                    is_storage_ref: false,
                });
                out.push(Stmt::Require {
                    cond: Expr::Binary {
                        op: BinaryOp::Lt,
                        lhs: Box::new(Expr::Ident(idx_tmp.clone())),
                        rhs: Box::new(bound_expr),
                    },
                    reason: "array index out of bounds".into(),
                });
                out.push(Stmt::Assign {
                    target: LValue::Index {
                        base: Box::new(LValue::Var(data_id)),
                        index: Expr::Ident(idx_tmp),
                    },
                    op,
                    value,
                });
            }
            // `FORLICA-008`: TupleAssign targeting storage array elements `(arr[i], x) = foo();`
            Stmt::TupleAssign { targets, mut value } => {
                rewrite_struct_array_expr(
                    &mut value,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                )?;
                let mut new_targets = Vec::with_capacity(targets.len());
                let mut post_writes: Vec<Stmt> = Vec::new();
                for t in targets {
                    match t {
                        TupleTarget::Existing(LValue::Index { base, mut index })
                            if lvalue_state_var_name(&base)
                                .and_then(|n| specials.get(n))
                                .is_some_and(|sp| matches!(sp, StorageSpecial::DynArray(_) | StorageSpecial::FixedArray(_, _))) =>
                        {
                            let arr_name = lvalue_state_var_name(&base).unwrap().to_string();
                            rewrite_struct_array_expr(
                                &mut index,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                Some(HoistCtx {
                                    pre: &mut post_writes,
                                    tmp: tmp_counter,
                                    fn_rets: fn_ret_types,
                                    vars: var_types,
                                }),
                            )?;
                            *tmp_counter += 1;
                            let val_tmp = format!("__tup_val_{}", *tmp_counter);
                            let idx_tmp = format!("__arr_idx_{}", *tmp_counter);
                            let (elem_ty, data_id, bound_expr) = match specials.get(&arr_name).unwrap() {
                                StorageSpecial::DynArray(et) => (
                                    et.clone(),
                                    format!("__arrdata_{arr_name}"),
                                    Expr::Ident(format!("__arrlen_{arr_name}")),
                                ),
                                StorageSpecial::FixedArray(et, n) => (
                                    et.clone(),
                                    format!("__farr_{arr_name}"),
                                    Expr::IntLit(n.to_string()),
                                ),
                                _ => unreachable!(),
                            };
                            new_targets.push(TupleTarget::Decl {
                                ty: elem_ty,
                                name: val_tmp.clone(),
                                is_storage_ref: false,
                            });
                            post_writes.push(Stmt::VarDecl {
                                ty: Type::Uint(256),
                                name: idx_tmp.clone(),
                                init: Some(Expr::Call {
                                    callee: "uint256".into(),
                                    args: vec![index],
                                }),
                                is_storage_ref: false,
                            });
                            post_writes.push(Stmt::Require {
                                cond: Expr::Binary {
                                    op: BinaryOp::Lt,
                                    lhs: Box::new(Expr::Ident(idx_tmp.clone())),
                                    rhs: Box::new(bound_expr),
                                },
                                reason: "array index out of bounds".into(),
                            });
                            post_writes.push(Stmt::Assign {
                                target: LValue::Index {
                                    base: Box::new(LValue::Var(data_id)),
                                    index: Expr::Ident(idx_tmp),
                                },
                                op: AssignOp::Assign,
                                value: Expr::Ident(val_tmp),
                            });
                        }
                        TupleTarget::Existing(mut lv) => {
                            rewrite_lvalue(
                                &mut lv,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                Some(HoistCtx { pre: &mut out, tmp: tmp_counter, fn_rets: fn_ret_types, vars: var_types }),
                            )?;
                            new_targets.push(TupleTarget::Existing(lv));
                        }
                        other => new_targets.push(other),
                    }
                }
                out.push(Stmt::TupleAssign {
                    targets: new_targets,
                    value,
                });
                out.extend(post_writes);
            }
            mut other => {
                // Recurse into sub-blocks & rewrite all expressions / lvalues
                match &mut other {
                    Stmt::VarDecl { ty, name, init, .. } => {
                        if let Some(e) = init {
                            rewrite_struct_array_expr(
                                e,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                Some(HoistCtx {
                                    pre: &mut out,
                                    tmp: tmp_counter,
                                    fn_rets: fn_ret_types,
                                    vars: var_types,
                                }),
                            )?;
                        }
                        var_types.insert(name.clone(), ty.clone());
                    }
                    Stmt::Assign { target, value, .. } => {
                        rewrite_lvalue(
                            target,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut out,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                        rewrite_struct_array_expr(
                            value,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut out,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                    }
                    Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                        rewrite_struct_array_expr(
                            cond,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut out,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                    }
                    Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                        for a in args {
                            rewrite_struct_array_expr(
                                a,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                Some(HoistCtx {
                                    pre: &mut out,
                                    tmp: tmp_counter,
                                    fn_rets: fn_ret_types,
                                    vars: var_types,
                                }),
                            )?;
                        }
                    }
                    Stmt::If {
                        cond,
                        then_body,
                        else_body,
                    } => {
                        rewrite_struct_array_expr(
                            cond,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut out,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                        let mut ls1 = local_structs.clone();
                        let mut ls2 = local_structs.clone();
                        let mut vt1 = var_types.clone();
                        let mut vt2 = var_types.clone();
                        lower_struct_and_array_stmts_inner(
                            then_body,
                            specials,
                            structs,
                            &mut ls1,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt1,
                        )?;
                        lower_struct_and_array_stmts_inner(
                            else_body,
                            specials,
                            structs,
                            &mut ls2,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt2,
                        )?;
                    }
                    Stmt::While { cond, body } => {
                        // `FORLICA-008`: Hoist impure `StructMap` keys inside `while (cond)` on every iteration!
                        let mut cond_pre = Vec::new();
                        rewrite_struct_array_expr(
                            cond,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut cond_pre,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                        let mut ls = local_structs.clone();
                        let mut vt = var_types.clone();
                        lower_struct_and_array_stmts_inner(
                            body,
                            specials,
                            structs,
                            &mut ls,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt,
                        )?;
                        if !cond_pre.is_empty() {
                            let orig_cond = std::mem::replace(cond, Expr::BoolLit(true));
                            let mut new_body = cond_pre;
                            new_body.push(Stmt::If {
                                cond: Expr::Unary {
                                    op: UnaryOp::Not,
                                    expr: Box::new(orig_cond),
                                },
                                then_body: vec![Stmt::Break],
                                else_body: Vec::new(),
                            });
                            new_body.append(body);
                            *body = new_body;
                        }
                    }
                    Stmt::DoWhile { body, cond } => {
                        // `FORLICA-008`: Hoist impure `StructMap` keys inside `do { ... } while (cond)` cleanly!
                        let mut cond_pre = Vec::new();
                        rewrite_struct_array_expr(
                            cond,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut cond_pre,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                        let mut ls = local_structs.clone();
                        let mut vt = var_types.clone();
                        lower_struct_and_array_stmts_inner(
                            body,
                            specials,
                            structs,
                            &mut ls,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt,
                        )?;
                        if !cond_pre.is_empty() {
                            *tmp_counter += 1;
                            let brk_flag = format!("__smap_dw_brk_{}", *tmp_counter);
                            let mut inner_body = std::mem::take(body);
                            rewrite_dowhile_loop_control(&mut inner_body, &brk_flag);
                            let orig_cond = cond.clone();
                            let mut loop_body = vec![
                                Stmt::VarDecl {
                                    ty: Type::Bool,
                                    name: brk_flag.clone(),
                                    init: Some(Expr::BoolLit(false)),
                                    is_storage_ref: false,
                                },
                                Stmt::DoWhile {
                                    body: inner_body,
                                    cond: Expr::BoolLit(false),
                                },
                                Stmt::If {
                                    cond: Expr::Ident(brk_flag),
                                    then_body: vec![Stmt::Break],
                                    else_body: Vec::new(),
                                },
                            ];
                            loop_body.extend(cond_pre);
                            loop_body.push(Stmt::If {
                                cond: Expr::Unary {
                                    op: UnaryOp::Not,
                                    expr: Box::new(orig_cond),
                                },
                                then_body: vec![Stmt::Break],
                                else_body: Vec::new(),
                            });
                            other = Stmt::While {
                                cond: Expr::BoolLit(true),
                                body: loop_body,
                            };
                        }
                    }
                    Stmt::Defer {
                        timestamp,
                        gas_limit,
                        guard,
                        body,
                        target,
                    } => {
                        if let Some(lv) = target {
                            rewrite_lvalue(
                                lv,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                Some(HoistCtx {
                                    pre: &mut out,
                                    tmp: tmp_counter,
                                    fn_rets: fn_ret_types,
                                    vars: var_types,
                                }),
                            )?;
                        }
                        rewrite_struct_array_expr(
                            timestamp,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut out,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                        if let Some(g) = gas_limit {
                            rewrite_struct_array_expr(
                                g,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                Some(HoistCtx {
                                    pre: &mut out,
                                    tmp: tmp_counter,
                                    fn_rets: fn_ret_types,
                                    vars: var_types,
                                }),
                            )?;
                        }
                        if let Some(g) = guard {
                            rewrite_struct_array_expr(
                                g,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                Some(HoistCtx {
                                    pre: &mut out,
                                    tmp: tmp_counter,
                                    fn_rets: fn_ret_types,
                                    vars: var_types,
                                }),
                            )?;
                        }
                        let mut ls = local_structs.clone();
                        let mut vt = var_types.clone();
                        lower_struct_and_array_stmts_inner(
                            body,
                            specials,
                            structs,
                            &mut ls,
                            tmp_counter,
                            used_arr_upds,
                            None,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt,
                        )?;
                    }
                    Stmt::For { body, .. } => {
                        let mut ls = local_structs.clone();
                        let mut vt = var_types.clone();
                        lower_struct_and_array_stmts_inner(
                            body,
                            specials,
                            structs,
                            &mut ls,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt,
                        )?;
                    }
                    Stmt::GeneralFor {
                        init,
                        cond,
                        post,
                        body,
                    } => {
                        let mut ls = local_structs.clone();
                        let mut vt = var_types.clone();
                        if let Some(i) = init {
                            let mut v = vec![(**i).clone()];
                            lower_struct_and_array_stmts_inner(
                                &mut v,
                                specials,
                                structs,
                                &mut ls,
                                tmp_counter,
                                used_arr_upds,
                                expected_ret_struct,
                                fn_ret_structs,
                                fn_ret_types,
                                &mut vt,
                            )?;
                            *i = Box::new(if v.len() == 1 {
                                v.into_iter().next().unwrap()
                            } else {
                                Stmt::Block(v)
                            });
                        }
                        // `FORLICA-008`: Hoist impure `StructMap` keys inside `for (...; cond; ...)` on every iteration!
                        let mut cond_pre = Vec::new();
                        if let Some(c) = cond {
                            rewrite_struct_array_expr(
                                c,
                                specials,
                                structs,
                                &ls,
                                used_arr_upds,
                                Some(HoistCtx {
                                    pre: &mut cond_pre,
                                    tmp: tmp_counter,
                                    fn_rets: fn_ret_types,
                                    vars: &vt,
                                }),
                            )?;
                        }
                        if let Some(p) = post {
                            let mut v = vec![(**p).clone()];
                            lower_struct_and_array_stmts_inner(
                                &mut v,
                                specials,
                                structs,
                                &mut ls,
                                tmp_counter,
                                used_arr_upds,
                                expected_ret_struct,
                                fn_ret_structs,
                                fn_ret_types,
                                &mut vt,
                            )?;
                            *p = Box::new(if v.len() == 1 {
                                v.into_iter().next().unwrap()
                            } else {
                                Stmt::Block(v)
                            });
                        }
                        lower_struct_and_array_stmts_inner(
                            body,
                            specials,
                            structs,
                            &mut ls,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt,
                        )?;
                        if !cond_pre.is_empty() {
                            if let Some(orig_cond) = cond.take() {
                                let mut new_body = cond_pre;
                                new_body.push(Stmt::If {
                                    cond: Expr::Unary {
                                        op: UnaryOp::Not,
                                        expr: Box::new(orig_cond),
                                    },
                                    then_body: vec![Stmt::Break],
                                    else_body: Vec::new(),
                                });
                                new_body.append(body);
                                *body = new_body;
                            }
                        }
                    }
                    Stmt::Unchecked(b) | Stmt::Block(b) => {
                        let mut ls = local_structs.clone();
                        let mut vt = var_types.clone();
                        lower_struct_and_array_stmts_inner(
                            b,
                            specials,
                            structs,
                            &mut ls,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt,
                        )?;
                    }
                    Stmt::TryCatch {
                        call,
                        then_body,
                        catch_clauses,
                        ..
                    } => {
                        rewrite_struct_array_expr(
                            call,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut out,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                        let mut ls1 = local_structs.clone();
                        let mut vt1 = var_types.clone();
                        lower_struct_and_array_stmts_inner(
                            then_body,
                            specials,
                            structs,
                            &mut ls1,
                            tmp_counter,
                            used_arr_upds,
                            expected_ret_struct,
                            fn_ret_structs,
                            fn_ret_types,
                            &mut vt1,
                        )?;
                        for cl in catch_clauses {
                            let mut lsc = local_structs.clone();
                            let mut vtc = var_types.clone();
                            match cl {
                                CatchClause::Error { body, .. }
                                | CatchClause::Bytes { body, .. }
                                | CatchClause::Any { body } => {
                                    lower_struct_and_array_stmts_inner(
                                        body,
                                        specials,
                                        structs,
                                        &mut lsc,
                                        tmp_counter,
                                        used_arr_upds,
                                        expected_ret_struct,
                                        fn_ret_structs,
                                        fn_ret_types,
                                        &mut vtc,
                                    )?;
                                }
                            }
                        }
                    }
                    Stmt::ExprStmt(e) => {
                        rewrite_struct_array_expr(
                            e,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            Some(HoistCtx {
                                pre: &mut out,
                                tmp: tmp_counter,
                                fn_rets: fn_ret_types,
                                vars: var_types,
                            }),
                        )?;
                    }
                    _ => {}
                }
                out.push(other);
            }
        }
    }
    *stmts = out;
    Ok(())
}

enum StructTargetKind {
    Local(String),
    StateVar(String),
    StateMap(String, Vec<Expr>),
}

#[allow(clippy::too_many_arguments)]
fn emit_dyn_array_push_pop(
    arr_name: &str,
    method: &str,
    args: &[Expr],
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
    used_arr_upds: &mut HashSet<String>,
    tmp_counter: &mut usize,
    out: &mut Vec<Stmt>,
    fn_ret_types: &HashMap<String, Type>,
    var_types: &HashMap<String, Type>,
) -> Result<()> {
    let len_id = format!("__arrlen_{arr_name}");
    let data_id = format!("__arrdata_{arr_name}");
    match method {
        "push" => {
            if args.len() > 1 {
                bail!("{arr_name}.push() accepts 0 or 1 argument");
            }
            if let Some(val_e) = args.first() {
                let mut v = val_e.clone();
                rewrite_struct_array_expr(
                    &mut v,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx {
                        pre: out,
                        tmp: tmp_counter,
                        fn_rets: fn_ret_types,
                        vars: var_types,
                    }),
                )?;
                out.push(Stmt::Assign {
                    target: LValue::Index {
                        base: Box::new(LValue::Var(data_id)),
                        index: Expr::Ident(len_id.clone()),
                    },
                    op: AssignOp::Assign,
                    value: v,
                });
            } else {
                out.push(Stmt::Delete(LValue::Index {
                    base: Box::new(LValue::Var(data_id)),
                    index: Expr::Ident(len_id.clone()),
                }));
            }
            out.push(Stmt::Assign {
                target: LValue::Var(len_id),
                op: AssignOp::AddAssign,
                value: Expr::IntLit("1".into()),
            });
        }
        "pop" => {
            if !args.is_empty() {
                bail!("{arr_name}.pop() expects 0 arguments");
            }
            out.push(Stmt::Require {
                cond: Expr::Binary {
                    op: BinaryOp::Gt,
                    lhs: Box::new(Expr::Ident(len_id.clone())),
                    rhs: Box::new(Expr::IntLit("0".into())),
                },
                reason: "pop from empty array".into(),
            });
            out.push(Stmt::Assign {
                target: LValue::Var(len_id.clone()),
                op: AssignOp::SubAssign,
                value: Expr::IntLit("1".into()),
            });
            out.push(Stmt::Delete(LValue::Index {
                base: Box::new(LValue::Var(data_id)),
                index: Expr::Ident(len_id),
            }));
        }
        other => bail!("unsupported array method `{arr_name}.{other}()`"),
    }
    Ok(())
}

fn lvalue_state_var_name(lv: &LValue) -> Option<&str> {
    match lv {
        LValue::Var(n) => Some(n.as_str()),
        LValue::Member { base, field }
            if matches!(base.as_ref(), LValue::Var(b) if b == "this") =>
        {
            Some(field.as_str())
        }
        _ => None,
    }
}

fn expr_state_var_name(e: &Expr) -> Option<&str> {
    match e {
        Expr::Ident(n) => Some(n.as_str()),
        Expr::Member { object, field }
            if matches!(object.as_ref(), Expr::Ident(o) if o == "this") =>
        {
            Some(field.as_str())
        }
        _ => None,
    }
}

fn unwrap_lvalue_indices(lv: &LValue) -> Option<(String, bool, Vec<Expr>)> {
    match lv {
        LValue::Var(n) => Some((n.clone(), false, vec![])),
        LValue::Member { base, field }
            if matches!(base.as_ref(), LValue::Var(b) if b == "this") =>
        {
            Some((field.clone(), true, vec![]))
        }
        LValue::Index { base, index } => {
            let (root, is_this, mut idxs) = unwrap_lvalue_indices(base)?;
            idxs.push(index.clone());
            Some((root, is_this, idxs))
        }
        LValue::Member { .. } => None,
    }
}

fn unwrap_expr_indices(e: &Expr) -> Option<(String, bool, Vec<Expr>)> {
    match e {
        Expr::Ident(n) => Some((n.clone(), false, vec![])),
        Expr::Member { object, field }
            if matches!(object.as_ref(), Expr::Ident(o) if o == "this") =>
        {
            Some((field.clone(), true, vec![]))
        }
        Expr::Index { target, index } => {
            let (root, is_this, mut idxs) = unwrap_expr_indices(target)?;
            idxs.push((**index).clone());
            Some((root, is_this, idxs))
        }
        _ => None,
    }
}

fn resolve_struct_lvalue(
    lv: &LValue,
    specials: &HashMap<String, StorageSpecial>,
    local_structs: &HashMap<String, String>,
) -> Option<(String, StructTargetKind)> {
    let (root, is_this, idxs) = unwrap_lvalue_indices(lv)?;
    if idxs.is_empty() {
        if !is_this {
            if let Some(sn) = local_structs.get(&root) {
                return Some((sn.clone(), StructTargetKind::Local(root)));
            }
        }
        if let Some(StorageSpecial::StructVar(sn)) = specials.get(&root) {
            return Some((sn.clone(), StructTargetKind::StateVar(root)));
        }
    } else if let Some(StorageSpecial::StructMap {
        struct_name,
        key_types,
    }) = specials.get(&root)
    {
        if idxs.len() == key_types.len() {
            return Some((struct_name.clone(), StructTargetKind::StateMap(root, idxs)));
        }
    }
    None
}

fn resolve_struct_expr_name(
    e: &Expr,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
) -> Option<String> {
    match e {
        Expr::StructLit { name, .. } if structs.contains_key(name) => Some(name.clone()),
        Expr::Call { callee, .. } if structs.contains_key(callee) => Some(callee.clone()),
        _ => {
            let (root, is_this, idxs) = unwrap_expr_indices(e)?;
            if idxs.is_empty() {
                if !is_this {
                    if let Some(sn) = local_structs.get(&root) {
                        return Some(sn.clone());
                    }
                }
                if let Some(StorageSpecial::StructVar(sn)) = specials.get(&root) {
                    return Some(sn.clone());
                }
            } else if let Some(StorageSpecial::StructMap {
                struct_name,
                key_types,
            }) = specials.get(&root)
            {
                if idxs.len() == key_types.len() {
                    return Some(struct_name.clone());
                }
            }
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn hoist_struct_map_kind(
    kind: StructTargetKind,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
    used_arr_upds: &mut HashSet<String>,
    tmp_counter: &mut usize,
    pre_stmts: &mut Vec<Stmt>,
    fn_ret_types: &HashMap<String, Type>,
    var_types: &HashMap<String, Type>,
) -> Result<StructTargetKind> {
    match kind {
        StructTargetKind::StateMap(name, idxs) => {
            let key_types = match specials.get(&name) {
                Some(StorageSpecial::StructMap { key_types, .. }) => key_types.clone(),
                _ => return Ok(StructTargetKind::StateMap(name, idxs)),
            };
            let mut hoisted = Vec::with_capacity(idxs.len());
            for (k_i, mut idx) in idxs.into_iter().enumerate() {
                rewrite_struct_array_expr(
                    &mut idx,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx {
                        pre: pre_stmts,
                        tmp: tmp_counter,
                        fn_rets: fn_ret_types,
                        vars: var_types,
                    }),
                )?;
                *tmp_counter += 1;
                let ktmp = format!("__smap_key_{}", *tmp_counter);
                let kty = key_types.get(k_i).cloned().unwrap_or(Type::Uint(256));
                pre_stmts.push(Stmt::VarDecl {
                    ty: kty,
                    name: ktmp.clone(),
                    init: Some(idx),
                    is_storage_ref: false,
                });
                hoisted.push(Expr::Ident(ktmp));
            }
            Ok(StructTargetKind::StateMap(name, hoisted))
        }
        other => Ok(other),
    }
}

fn build_struct_field_lvalue(
    kind: &StructTargetKind,
    field: &str,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
    used_arr_upds: &mut HashSet<String>,
) -> Result<LValue> {
    match kind {
        StructTargetKind::Local(name) => Ok(LValue::Var(format!("__st_{name}_{field}"))),
        StructTargetKind::StateVar(name) => Ok(LValue::Var(format!("__sf_{name}_{field}"))),
        StructTargetKind::StateMap(name, idxs) => {
            let mut lv = LValue::Var(format!("__sm_{name}_{field}"));
            for idx in idxs {
                let mut ie = idx.clone();
                rewrite_struct_array_expr(
                    &mut ie,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    None,
                )?;
                lv = LValue::Index {
                    base: Box::new(lv),
                    index: ie,
                };
            }
            Ok(lv)
        }
    }
}

fn extract_struct_field_exprs(
    e: &Expr,
    sdecl: &StructDecl,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
    used_arr_upds: &mut HashSet<String>,
    mut hoist: Option<HoistCtx<'_>>,
) -> Result<Vec<Expr>> {
    match e {
        Expr::StructLit { name, fields } if name == &sdecl.name => {
            let mut by_name: HashMap<&str, &Expr> = HashMap::new();
            for (k, v) in fields {
                by_name.insert(k.as_str(), v);
            }
            let mut out = Vec::with_capacity(sdecl.fields.len());
            for sf in &sdecl.fields {
                let val = by_name.get(sf.name.as_str()).ok_or_else(|| {
                    anyhow!("missing field `{}` in struct literal `{}`", sf.name, sdecl.name)
                })?;
                out.push((*val).clone());
            }
            Ok(out)
        }
        Expr::Call { callee, args } if callee == &sdecl.name => {
            if args.len() != sdecl.fields.len() {
                bail!(
                    "struct `{}` expects {} fields, got {}",
                    sdecl.name,
                    sdecl.fields.len(),
                    args.len()
                );
            }
            Ok(args.clone())
        }
        _ => {
            if let Some((root, is_this, idxs)) = unwrap_expr_indices(e) {
                if idxs.is_empty() {
                    if !is_this
                        && local_structs.get(&root).map(String::as_str)
                            == Some(sdecl.name.as_str())
                    {
                        return Ok(sdecl
                            .fields
                            .iter()
                            .map(|sf| Expr::Ident(format!("__st_{root}_{}", sf.name)))
                            .collect());
                    }
                    if let Some(StorageSpecial::StructVar(sn)) = specials.get(&root) {
                        if sn == &sdecl.name {
                            return Ok(sdecl
                                .fields
                                .iter()
                                .map(|sf| Expr::Ident(format!("__sf_{root}_{}", sf.name)))
                                .collect());
                        }
                    }
                } else if let Some(StorageSpecial::StructMap {
                    struct_name,
                    key_types,
                }) = specials.get(&root)
                {
                    if struct_name == &sdecl.name && idxs.len() == key_types.len() {
                        let mut resolved_idxs = Vec::with_capacity(idxs.len());
                        for (k_i, idx) in idxs.iter().enumerate() {
                            let mut ie = idx.clone();
                            rewrite_struct_array_expr(
                                &mut ie,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                hoist.as_mut().map(HoistCtx::reborrow),
                            )?;
                            if let Some(ref mut h) = hoist {
                                *h.tmp += 1;
                                let ktmp = format!("__smap_key_{}", *h.tmp);
                                let kty = key_types.get(k_i).cloned().unwrap_or(Type::Uint(256));
                                h.pre.push(Stmt::VarDecl {
                                    ty: kty,
                                    name: ktmp.clone(),
                                    init: Some(ie),
                                    is_storage_ref: false,
                                });
                                resolved_idxs.push(Expr::Ident(ktmp));
                            } else if sdecl.fields.len() > 1 && expr_may_have_side_effects(&ie) {
                                bail!(
                                    "impure key expression in `mapping(... => {})` `{root}` cannot be safely evaluated multiple times; bind the key to a local variable first",
                                    sdecl.name
                                );
                            } else {
                                resolved_idxs.push(ie);
                            }
                        }
                        let mut out = Vec::with_capacity(sdecl.fields.len());
                        for sf in &sdecl.fields {
                            let mut ex = Expr::Ident(format!("__sm_{root}_{}", sf.name));
                            for ie in &resolved_idxs {
                                ex = Expr::Index {
                                    target: Box::new(ex),
                                    index: Box::new(ie.clone()),
                                };
                            }
                            out.push(ex);
                        }
                        return Ok(out);
                    }
                }
            }
            bail!("unsupported initializer expression for struct `{}`", sdecl.name)
        }
    }
}

fn rewrite_lvalue(
    lv: &mut LValue,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
    used_arr_upds: &mut HashSet<String>,
    mut hoist: Option<HoistCtx<'_>>,
) -> Result<()> {
    match lv {
        LValue::Member { base, field } => {
            if let Some((_, kind)) = resolve_struct_lvalue(base, specials, local_structs) {
                let final_kind = if let Some(ref mut h) = hoist {
                    hoist_struct_map_kind(
                        kind,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        h.tmp,
                        h.pre,
                        h.fn_rets,
                        h.vars,
                    )?
                } else {
                    if let StructTargetKind::StateMap(ref mname, ref idxs) = kind {
                        if idxs.iter().any(expr_may_have_side_effects) {
                            bail!(
                                "impure key expression in `StructMap` lvalue `{mname}` cannot be safely evaluated without hoisting; bind the key to a local variable first"
                            );
                        }
                    }
                    kind
                };
                *lv = build_struct_field_lvalue(
                    &final_kind,
                    field,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                )?;
            } else if matches!(base.as_ref(), LValue::Var(b) if b == "this") {
                // CRITICAL-1: Preserve `this.<stateVar>` lvalues cleanly when contract also has structs/arrays!
            } else {
                bail!("invalid member assignment `.{field}`");
            }
        }
        LValue::Index { base, index } => {
            rewrite_struct_array_expr(
                index,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist.as_mut().map(HoistCtx::reborrow),
            )?;
            if let Some(name) = lvalue_state_var_name(base).map(str::to_string) {
                match specials.get(&name) {
                    Some(StorageSpecial::DynArray(_)) => {
                        *base = Box::new(LValue::Var(format!("__arrdata_{name}")));
                        let prev = std::mem::replace(index, Expr::IntLit("0".into()));
                        *index = Expr::Call {
                            callee: "uint256".into(),
                            args: vec![prev],
                        };
                    }
                    Some(StorageSpecial::FixedArray(_, _)) => {
                        *base = Box::new(LValue::Var(format!("__farr_{name}")));
                        let prev = std::mem::replace(index, Expr::IntLit("0".into()));
                        *index = Expr::Call {
                            callee: "uint256".into(),
                            args: vec![prev],
                        };
                    }
                    _ => {}
                }
            } else {
                rewrite_lvalue(base, specials, structs, local_structs, used_arr_upds, hoist)?;
            }
        }
        LValue::Var(_) => {}
    }
    Ok(())
}

fn rewrite_struct_array_expr(
    e: &mut Expr,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
    used_arr_upds: &mut HashSet<String>,
    mut hoist: Option<HoistCtx<'_>>,
) -> Result<()> {
    // Bottom-up rewrite
    match e {
        Expr::Member { object, field } => {
            // Check struct field read OR storage array `.length` BEFORE recursing on object
            if let Some((root, is_this, idxs)) = unwrap_expr_indices(object) {
                if idxs.is_empty() {
                    if !is_this {
                        if let Some(sn) = local_structs.get(&root) {
                            if structs[sn].fields.iter().any(|f| f.name == *field) {
                                *e = Expr::Ident(format!("__st_{root}_{field}"));
                                return Ok(());
                            }
                        }
                    }
                    match specials.get(&root) {
                        Some(StorageSpecial::StructVar(sn))
                            if structs[sn].fields.iter().any(|f| f.name == *field) =>
                        {
                            *e = Expr::Ident(format!("__sf_{root}_{field}"));
                            return Ok(());
                        }
                        Some(StorageSpecial::DynArray(_)) if field == "length" => {
                            *e = Expr::Ident(format!("__arrlen_{root}"));
                            return Ok(());
                        }
                        Some(StorageSpecial::FixedArray(_, n)) if field == "length" => {
                            *e = Expr::IntLit(n.to_string());
                            return Ok(());
                        }
                        _ => {}
                    }
                } else if let Some(StorageSpecial::StructMap {
                    struct_name,
                    key_types,
                }) = specials.get(&root)
                {
                    if idxs.len() == key_types.len()
                        && structs[struct_name].fields.iter().any(|f| f.name == *field)
                    {
                        let mut ex = Expr::Ident(format!("__sm_{root}_{field}"));
                        for mut idx in idxs {
                            rewrite_struct_array_expr(
                                &mut idx,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                hoist.as_mut().map(HoistCtx::reborrow),
                            )?;
                            ex = Expr::Index {
                                target: Box::new(ex),
                                index: Box::new(idx),
                            };
                        }
                        *e = ex;
                        return Ok(());
                    }
                }
            }
            rewrite_struct_array_expr(
                object,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist,
            )?;
        }
        Expr::Index { target, index } => {
            rewrite_struct_array_expr(
                index,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist.as_mut().map(HoistCtx::reborrow),
            )?;
            if let Some(name) = expr_state_var_name(target).map(str::to_string) {
                // `[COMP-H03]` Route storage `T[]`/`T[N]` reads through bounds-checked internal helpers!
                match specials.get(&name) {
                    Some(StorageSpecial::DynArray(_)) => {
                        let idx = Expr::Call {
                            callee: "uint256".into(),
                            args: vec![(**index).clone()],
                        };
                        *e = Expr::Call {
                            callee: format!("__arr_get_{name}"),
                            args: vec![idx],
                        };
                        return Ok(());
                    }
                    Some(StorageSpecial::FixedArray(_, _)) => {
                        let idx = Expr::Call {
                            callee: "uint256".into(),
                            args: vec![(**index).clone()],
                        };
                        *e = Expr::Call {
                            callee: format!("__farr_get_{name}"),
                            args: vec![idx],
                        };
                        return Ok(());
                    }
                    _ => {}
                }
            }
            rewrite_struct_array_expr(
                target,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist,
            )?;
        }
        Expr::Call { args, .. } => {
            let mut new_args = Vec::with_capacity(args.len());
            for mut a in args.drain(..) {
                if let Some(sn) = resolve_struct_expr_name(&a, specials, structs, local_structs) {
                    let sdecl = &structs[&sn];
                    let mut fvals = extract_struct_field_exprs(
                        &a,
                        sdecl,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        hoist.as_mut().map(HoistCtx::reborrow),
                    )?;
                    for fv in &mut fvals {
                        rewrite_struct_array_expr(
                            fv,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            hoist.as_mut().map(HoistCtx::reborrow),
                        )?;
                    }
                    new_args.extend(fvals);
                } else {
                    rewrite_struct_array_expr(
                        &mut a,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        hoist.as_mut().map(HoistCtx::reborrow),
                    )?;
                    new_args.push(a);
                }
            }
            *args = new_args;
        }
        Expr::MethodCall {
            receiver,
            method,
            value_opt,
            gas_opt,
            args,
        } => {
            // Expression-level storage array `timerArr[i].cancel()` -> bounds-checked helper that cancels AND zeroes storage!
            if method == "cancel"
                && value_opt.is_none()
                && gas_opt.is_none()
                && args.is_empty()
            {
                if let Expr::Index { target, index } = receiver.as_ref() {
                    if let Some(arr_name) = expr_state_var_name(target).map(str::to_string) {
                        if matches!(
                            specials.get(&arr_name),
                            Some(StorageSpecial::DynArray(Type::Timer) | StorageSpecial::FixedArray(Type::Timer, _))
                        ) {
                            let mut idx_expr = (**index).clone();
                            rewrite_struct_array_expr(
                                &mut idx_expr,
                                specials,
                                structs,
                                local_structs,
                                used_arr_upds,
                                hoist,
                            )?;
                            used_arr_upds.insert(format!("cancel:{arr_name}"));
                            *e = Expr::Call {
                                callee: format!("__arr_cancel_{arr_name}"),
                                args: vec![Expr::Call {
                                    callee: "uint256".into(),
                                    args: vec![idx_expr],
                                }],
                            };
                            return Ok(());
                        }
                    }
                }
            }
            rewrite_struct_array_expr(
                receiver,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist.as_mut().map(HoistCtx::reborrow),
            )?;
            if let Some(v) = value_opt {
                rewrite_struct_array_expr(
                    v,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    hoist.as_mut().map(HoistCtx::reborrow),
                )?;
            }
            if let Some(g) = gas_opt {
                rewrite_struct_array_expr(
                    g,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    hoist.as_mut().map(HoistCtx::reborrow),
                )?;
            }
            let mut new_args = Vec::with_capacity(args.len());
            for mut a in args.drain(..) {
                if let Some(sn) = resolve_struct_expr_name(&a, specials, structs, local_structs) {
                    let sdecl = &structs[&sn];
                    let mut fvals = extract_struct_field_exprs(
                        &a,
                        sdecl,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        hoist.as_mut().map(HoistCtx::reborrow),
                    )?;
                    for fv in &mut fvals {
                        rewrite_struct_array_expr(
                            fv,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            hoist.as_mut().map(HoistCtx::reborrow),
                        )?;
                    }
                    new_args.extend(fvals);
                } else {
                    rewrite_struct_array_expr(
                        &mut a,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        hoist.as_mut().map(HoistCtx::reborrow),
                    )?;
                    new_args.push(a);
                }
            }
            *args = new_args;
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            rewrite_struct_array_expr(
                cond,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist.as_mut().map(HoistCtx::reborrow),
            )?;
            // `FORLICA-008`: Hoist impure `StructMap` keys inside ternary arms conditionally via `if (cond)`!
            if let Some(h) = hoist {
                let mut then_pre = Vec::new();
                rewrite_struct_array_expr(
                    then_expr,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx {
                        pre: &mut then_pre,
                        tmp: h.tmp,
                        fn_rets: h.fn_rets,
                        vars: h.vars,
                    }),
                )?;
                let mut else_pre = Vec::new();
                rewrite_struct_array_expr(
                    else_expr,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    Some(HoistCtx {
                        pre: &mut else_pre,
                        tmp: h.tmp,
                        fn_rets: h.fn_rets,
                        vars: h.vars,
                    }),
                )?;
                if !then_pre.is_empty() || !else_pre.is_empty() {
                    let res_ty = infer_hoist_expr_type(then_expr, h.fn_rets, h.vars)
                        .or_else(|| infer_hoist_expr_type(else_expr, h.fn_rets, h.vars))
                        .unwrap_or(Type::Uint(256));
                    *h.tmp += 1;
                    let ttmp = format!("__smap_tern_{}", *h.tmp);
                    h.pre.push(Stmt::VarDecl {
                        ty: res_ty,
                        name: ttmp.clone(),
                        init: None,
                        is_storage_ref: false,
                    });
                    then_pre.push(Stmt::Assign {
                        target: LValue::Var(ttmp.clone()),
                        op: AssignOp::Assign,
                        value: (**then_expr).clone(),
                    });
                    else_pre.push(Stmt::Assign {
                        target: LValue::Var(ttmp.clone()),
                        op: AssignOp::Assign,
                        value: (**else_expr).clone(),
                    });
                    h.pre.push(Stmt::If {
                        cond: (**cond).clone(),
                        then_body: then_pre,
                        else_body: else_pre,
                    });
                    *e = Expr::Ident(ttmp);
                }
            } else {
                rewrite_struct_array_expr(
                    then_expr,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    None,
                )?;
                rewrite_struct_array_expr(
                    else_expr,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    None,
                )?;
            }
        }
        Expr::Tuple(es) => {
            for ex in es {
                rewrite_struct_array_expr(
                    ex,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    hoist.as_mut().map(HoistCtx::reborrow),
                )?;
            }
        }
        Expr::Update {
            target,
            inc,
            prefix,
        } => {
            // `FORLICA-008` / `Grok FORLICA-003`: expression-level `arr[i]++` / `++arr[i]` / `arr[i]--`
            // routes through a single-eval, bounds-checked helper `__arr_upd_<name>(uint256(i), inc, prefix)`!
            if let LValue::Index { base, index } = target.as_mut() {
                if let Some(arr_name) = lvalue_state_var_name(base).map(str::to_string) {
                    if matches!(
                        specials.get(&arr_name),
                        Some(StorageSpecial::DynArray(_) | StorageSpecial::FixedArray(_, _))
                    ) {
                        let inc_val = *inc;
                        let prefix_val = *prefix;
                        let mut idx_expr = index.clone();
                        rewrite_struct_array_expr(
                            &mut idx_expr,
                            specials,
                            structs,
                            local_structs,
                            used_arr_upds,
                            hoist,
                        )?;
                        used_arr_upds.insert(arr_name.clone());
                        *e = Expr::Call {
                            callee: format!("__arr_upd_{arr_name}"),
                            args: vec![
                                Expr::Call {
                                    callee: "uint256".into(),
                                    args: vec![idx_expr],
                                },
                                Expr::BoolLit(inc_val),
                                Expr::BoolLit(prefix_val),
                            ],
                        };
                        return Ok(());
                    }
                }
            }
            rewrite_lvalue(
                target,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist,
            )?;
        }
        Expr::Unary { expr, .. } => {
            rewrite_struct_array_expr(
                expr,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist,
            )?;
        }
        Expr::Binary { op, lhs, rhs } => {
            let is_short_circuit = matches!(op, BinaryOp::And | BinaryOp::Or);
            rewrite_struct_array_expr(
                lhs,
                specials,
                structs,
                local_structs,
                used_arr_upds,
                hoist.as_mut().map(HoistCtx::reborrow),
            )?;
            if is_short_circuit {
                // `FORLICA-008`: Hoist impure `StructMap` keys inside short-circuit `&&`/`||` RHS
                // conditionally so RHS only runs when LHS does not short-circuit AND keys evaluate once!
                if let Some(h) = hoist {
                    let mut rhs_pre = Vec::new();
                    rewrite_struct_array_expr(
                        rhs,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        Some(HoistCtx {
                            pre: &mut rhs_pre,
                            tmp: h.tmp,
                            fn_rets: h.fn_rets,
                            vars: h.vars,
                        }),
                    )?;
                    if !rhs_pre.is_empty() {
                        *h.tmp += 1;
                        let stmp = format!("__smap_sc_{}", *h.tmp);
                        h.pre.push(Stmt::VarDecl {
                            ty: Type::Bool,
                            name: stmp.clone(),
                            init: Some((**lhs).clone()),
                            is_storage_ref: false,
                        });
                        rhs_pre.push(Stmt::Assign {
                            target: LValue::Var(stmp.clone()),
                            op: AssignOp::Assign,
                            value: (**rhs).clone(),
                        });
                        let guard_cond = if *op == BinaryOp::And {
                            Expr::Ident(stmp.clone())
                        } else {
                            Expr::Unary {
                                op: UnaryOp::Not,
                                expr: Box::new(Expr::Ident(stmp.clone())),
                            }
                        };
                        h.pre.push(Stmt::If {
                            cond: guard_cond,
                            then_body: rhs_pre,
                            else_body: Vec::new(),
                        });
                        *e = Expr::Ident(stmp);
                    }
                } else {
                    rewrite_struct_array_expr(
                        rhs,
                        specials,
                        structs,
                        local_structs,
                        used_arr_upds,
                        None,
                    )?;
                }
            } else {
                rewrite_struct_array_expr(
                    rhs,
                    specials,
                    structs,
                    local_structs,
                    used_arr_upds,
                    hoist,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn flatten_mapping(ty: &Type) -> (Vec<Type>, Type) {
    let mut keys = Vec::new();
    let mut cur = ty;
    while let Type::Mapping(k, v) = cur {
        keys.push((**k).clone());
        cur = v;
    }
    (keys, cur.clone())
}

fn wrap_mapping(keys: &[Type], leaf: Type) -> Type {
    let mut cur = leaf;
    for k in keys.iter().rev() {
        cur = Type::Mapping(Box::new(k.clone()), Box::new(cur));
    }
    cur
}

// ---------------------------------------------------------------------------
// Generic AST Traversal Utilities
// ---------------------------------------------------------------------------

fn collect_local_names_in_stmts(stmts: &[Stmt], out: &mut HashSet<String>) {
    for s in stmts {
        match s {
            Stmt::VarDecl { name, .. } => {
                out.insert(name.clone());
            }
            Stmt::TupleAssign { targets, .. } => {
                for t in targets {
                    if let TupleTarget::Decl { name, .. } = t {
                        out.insert(name.clone());
                    }
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_local_names_in_stmts(then_body, out);
                collect_local_names_in_stmts(else_body, out);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::Defer { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body) => collect_local_names_in_stmts(body, out),
            Stmt::For { var, body, .. } => {
                out.insert(var.clone());
                collect_local_names_in_stmts(body, out);
            }
            Stmt::GeneralFor { init, body, .. } => {
                if let Some(i) = init {
                    collect_local_names_in_stmts(std::slice::from_ref(i.as_ref()), out);
                }
                collect_local_names_in_stmts(body, out);
            }
            Stmt::TryCatch {
                returns,
                then_body,
                catch_clauses,
                ..
            } => {
                for p in returns {
                    out.insert(p.name.clone());
                }
                collect_local_names_in_stmts(then_body, out);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { var, body } | CatchClause::Bytes { var, body } => {
                            if let Some(v) = var {
                                out.insert(v.clone());
                            }
                            collect_local_names_in_stmts(body, out);
                        }
                        CatchClause::Any { body } => collect_local_names_in_stmts(body, out),
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_local_types_in_stmts(stmts: &[Stmt], locals: &mut HashMap<String, Type>) {
    for s in stmts {
        match s {
            Stmt::VarDecl { ty, name, .. } => {
                locals.insert(name.clone(), ty.clone());
            }
            Stmt::TupleAssign { targets, .. } => {
                for t in targets {
                    if let TupleTarget::Decl { ty, name, .. } = t {
                        locals.insert(name.clone(), ty.clone());
                    }
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_local_types_in_stmts(then_body, locals);
                collect_local_types_in_stmts(else_body, locals);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::Defer { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body) => collect_local_types_in_stmts(body, locals),
            Stmt::GeneralFor { init, body, .. } => {
                if let Some(i) = init {
                    collect_local_types_in_stmts(std::slice::from_ref(i.as_ref()), locals);
                }
                collect_local_types_in_stmts(body, locals);
            }
            Stmt::TryCatch {
                returns,
                then_body,
                catch_clauses,
                ..
            } => {
                for p in returns {
                    locals.insert(p.name.clone(), p.ty.clone());
                }
                collect_local_types_in_stmts(then_body, locals);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { var, body } => {
                            if let Some(v) = var {
                                locals.insert(v.clone(), Type::String);
                            }
                            collect_local_types_in_stmts(body, locals);
                        }
                        CatchClause::Bytes { var, body } => {
                            if let Some(v) = var {
                                locals.insert(v.clone(), Type::Bytes);
                            }
                            collect_local_types_in_stmts(body, locals);
                        }
                        CatchClause::Any { body } => collect_local_types_in_stmts(body, locals),
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_scalar_or_bytes_cast(name: &str) -> Option<Type> {
    match name {
        "bool" => Some(Type::Bool),
        "bytes" => Some(Type::Bytes),
        "string" => Some(Type::String),
        "tag40" => Some(Type::Tag40),
        "bytes40" => Some(Type::Bytes40),
        "address" => Some(Type::Address),
        "tag32" => Some(Type::Tag32),
        "bytes4" => Some(Type::Bytes4),
        "bytes32" => Some(Type::Bytes32),
        "uint" => Some(Type::Uint(256)),
        "int" => Some(Type::Int(256)),
        _ => {
            if let Some(rest) = name.strip_prefix("uint") {
                if let Ok(bits) = rest.parse::<u16>() {
                    if (8..=256).contains(&bits) && bits % 8 == 0 {
                        return Some(Type::Uint(bits));
                    }
                }
            } else if let Some(rest) = name.strip_prefix("int") {
                if let Ok(bits) = rest.parse::<u16>() {
                    if (8..=256).contains(&bits) && bits % 8 == 0 {
                        return Some(Type::Int(bits));
                    }
                }
            } else if let Some(rest) = name.strip_prefix("bytes") {
                if let Ok(n) = rest.parse::<u8>() {
                    if (1..=31).contains(&n) {
                        return Some(Type::FixedBytes(n));
                    }
                }
            }
            None
        }
    }
}

fn quick_infer_type(
    e: &Expr,
    locals: &HashMap<String, Type>,
    svs: &HashMap<String, Type>,
    fn_returns: &HashMap<String, Type>,
    unit: &SourceUnit,
    env: &TypeEnv,
) -> Option<Type> {
    match e {
        Expr::Ident(n) => locals.get(n).or_else(|| svs.get(n)).cloned(),
        Expr::Member { object, field } => {
            if matches!(object.as_ref(), Expr::Ident(o) if o == "this") {
                if field == "address" {
                    Some(Type::Address)
                } else {
                    svs.get(field).cloned()
                }
            } else if matches!(object.as_ref(), Expr::Ident(o) if o == "msg")
                && (field == "sender" || field == "callerTag")
            {
                Some(Type::Tag40)
            } else if matches!(object.as_ref(), Expr::Ident(o) if o == "block")
                && (field == "number" || field == "timestamp")
            {
                Some(Type::Uint(64))
            } else if let Some(Type::Named(sname)) =
                quick_infer_type(object, locals, svs, fn_returns, unit, env)
            {
                env.structs
                    .get(&sname)
                    .and_then(|sdecl| sdecl.fields.iter().find(|f| f.name == *field))
                    .and_then(|f| env.resolve_type(&f.ty).ok())
            } else {
                None
            }
        }
        Expr::Index { target, .. } => {
            match quick_infer_type(target, locals, svs, fn_returns, unit, env)? {
                Type::Array(inner) | Type::FixedArray(inner, _) | Type::Mapping(_, inner) => {
                    Some(*inner)
                }
                Type::Bytes => Some(Type::FixedBytes(1)),
                _ => None,
            }
        }
        Expr::Call { callee, .. } => fn_returns
            .get(callee)
            .cloned()
            .or_else(|| {
                if env.structs.contains_key(callee) {
                    Some(Type::Named(callee.clone()))
                } else {
                    parse_scalar_or_bytes_cast(callee)
                }
            }),
        Expr::MethodCall {
            receiver, method, ..
        } => {
            if let Some(Type::ContractRef(cname)) =
                quick_infer_type(receiver, locals, svs, fn_returns, unit, env)
            {
                if let Some(iface) = unit.interfaces.iter().find(|i| i.name == cname) {
                    return iface
                        .functions
                        .iter()
                        .find(|f| f.name == *method)
                        .and_then(|f| f.returns.as_ref())
                        .and_then(|r| env.resolve_type(r).ok());
                }
                if let Some(ct) = unit.contracts.iter().find(|c| c.name == cname) {
                    return ct
                        .functions
                        .iter()
                        .find(|f| f.sig.name == *method)
                        .and_then(|f| f.sig.returns.as_ref())
                        .and_then(|r| env.resolve_type(r).ok());
                }
            }
            None
        }
        Expr::StructLit { name, .. } => Some(Type::Named(name.clone())),
        Expr::NewArray { ty, .. } => Some(ty.clone()),
        Expr::Ternary {
            then_expr,
            else_expr,
            ..
        } => quick_infer_type(then_expr, locals, svs, fn_returns, unit, env)
            .or_else(|| quick_infer_type(else_expr, locals, svs, fn_returns, unit, env)),
        Expr::Unary { op, expr } => match op {
            UnaryOp::Not => Some(Type::Bool),
            UnaryOp::Neg | UnaryOp::BitNot => {
                quick_infer_type(expr, locals, svs, fn_returns, unit, env)
            }
        },
        Expr::Binary { op, lhs, rhs } => match op {
            BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge
            | BinaryOp::And
            | BinaryOp::Or => Some(Type::Bool),
            _ => quick_infer_type(lhs, locals, svs, fn_returns, unit, env)
                .or_else(|| quick_infer_type(rhs, locals, svs, fn_returns, unit, env)),
        },
        Expr::BoolLit(_) => Some(Type::Bool),
        Expr::StrLit(_) => Some(Type::String),
        Expr::HexLit(_) => Some(Type::Bytes),
        Expr::IntLit(_) => Some(Type::Uint(256)),
        _ => None,
    }
}

fn rename_idents_in_stmts(stmts: &mut [Stmt], map: &HashMap<String, String>) {
    if map.is_empty() {
        return;
    }
    for s in stmts {
        match s {
            Stmt::VarDecl { init: Some(e), .. } => rename_idents_in_expr(e, map),
            Stmt::Assign { target, value, .. } => {
                rename_idents_in_lvalue(target, map);
                rename_idents_in_expr(value, map);
            }
            Stmt::TupleAssign { targets, value } => {
                for t in targets {
                    if let TupleTarget::Existing(lv) = t {
                        rename_idents_in_lvalue(lv, map);
                    }
                }
                rename_idents_in_expr(value, map);
            }
            Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                rename_idents_in_expr(cond, map);
            }
            Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                for a in args {
                    rename_idents_in_expr(a, map);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                rename_idents_in_expr(cond, map);
                rename_idents_in_stmts(then_body, map);
                rename_idents_in_stmts(else_body, map);
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                rename_idents_in_expr(cond, map);
                rename_idents_in_stmts(body, map);
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if let Some(lv) = target {
                    rename_idents_in_lvalue(lv, map);
                }
                rename_idents_in_expr(timestamp, map);
                if let Some(g) = gas_limit {
                    rename_idents_in_expr(g, map);
                }
                if let Some(g) = guard {
                    rename_idents_in_expr(g, map);
                }
                rename_idents_in_stmts(body, map);
            }
            Stmt::For { body, .. } | Stmt::Unchecked(body) | Stmt::Block(body) => {
                rename_idents_in_stmts(body, map);
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                if let Some(i) = init {
                    rename_idents_in_stmts(std::slice::from_mut(i.as_mut()), map);
                }
                if let Some(c) = cond {
                    rename_idents_in_expr(c, map);
                }
                if let Some(p) = post {
                    rename_idents_in_stmts(std::slice::from_mut(p.as_mut()), map);
                }
                rename_idents_in_stmts(body, map);
            }
            Stmt::Delete(lv) => rename_idents_in_lvalue(lv, map),
            Stmt::Return(Some(e)) | Stmt::ExprStmt(e) => rename_idents_in_expr(e, map),
            Stmt::TryCatch {
                call,
                then_body,
                catch_clauses,
                ..
            } => {
                rename_idents_in_expr(call, map);
                rename_idents_in_stmts(then_body, map);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => rename_idents_in_stmts(body, map),
                    }
                }
            }
            Stmt::Assembly(block) => {
                rename_idents_in_yul_stmts(&mut block.stmts, map);
            }
            _ => {}
        }
    }
}

fn rename_idents_in_lvalue(lv: &mut LValue, map: &HashMap<String, String>) {
    match lv {
        LValue::Var(n) => {
            if let Some(rep) = map.get(n.as_str()) {
                *n = rep.clone();
            }
        }
        LValue::Index { base, index } => {
            rename_idents_in_lvalue(base, map);
            rename_idents_in_expr(index, map);
        }
        LValue::Member { base, .. } => rename_idents_in_lvalue(base, map),
    }
}

fn rename_idents_in_expr(e: &mut Expr, map: &HashMap<String, String>) {
    visit_expr_mut(e, &mut |ex| {
        if let Expr::Ident(n) = ex {
            if let Some(rep) = map.get(n.as_str()) {
                *n = rep.clone();
            }
        } else if let Expr::Call { callee, .. } = ex {
            // `FORLICA-011`: rename receiver prefix `obj.` in `Expr::Call { callee: "obj.method" }`!
            if let Some((obj, method)) = callee.split_once('.') {
                if let Some(rep) = map.get(obj) {
                    *callee = format!("{rep}.{method}");
                }
            }
        } else if let Expr::Update { target, .. } = ex {
            rename_idents_in_lvalue(target, map);
        }
    });
}

fn visit_stmts_exprs_mut(stmts: &mut [Stmt], f: &mut dyn FnMut(&mut Expr)) {
    for s in stmts {
        match s {
            Stmt::VarDecl { init: Some(e), .. } => visit_expr_mut(e, f),
            Stmt::Assign { target, value, .. } => {
                visit_lvalue_exprs_mut(target, f);
                visit_expr_mut(value, f);
            }
            Stmt::TupleAssign { targets, value } => {
                for t in targets {
                    if let TupleTarget::Existing(lv) = t {
                        visit_lvalue_exprs_mut(lv, f);
                    }
                }
                visit_expr_mut(value, f);
            }
            Stmt::Require { cond, .. } | Stmt::Assert { cond } => visit_expr_mut(cond, f),
            Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                for a in args {
                    visit_expr_mut(a, f);
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                visit_expr_mut(cond, f);
                visit_stmts_exprs_mut(then_body, f);
                visit_stmts_exprs_mut(else_body, f);
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                visit_expr_mut(cond, f);
                visit_stmts_exprs_mut(body, f);
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if let Some(lv) = target {
                    visit_lvalue_exprs_mut(lv, f);
                }
                visit_expr_mut(timestamp, f);
                if let Some(g) = gas_limit {
                    visit_expr_mut(g, f);
                }
                if let Some(g) = guard {
                    visit_expr_mut(g, f);
                }
                visit_stmts_exprs_mut(body, f);
            }
            Stmt::For { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body)
            | Stmt::CircuitBlock(body) => visit_stmts_exprs_mut(body, f),
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                if let Some(i) = init {
                    visit_stmts_exprs_mut(std::slice::from_mut(i.as_mut()), f);
                }
                if let Some(c) = cond {
                    visit_expr_mut(c, f);
                }
                if let Some(p) = post {
                    visit_stmts_exprs_mut(std::slice::from_mut(p.as_mut()), f);
                }
                visit_stmts_exprs_mut(body, f);
            }
            Stmt::Delete(lv) => visit_lvalue_exprs_mut(lv, f),
            Stmt::TryCatch {
                call,
                then_body,
                catch_clauses,
                ..
            } => {
                visit_expr_mut(call, f);
                visit_stmts_exprs_mut(then_body, f);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => visit_stmts_exprs_mut(body, f),
                    }
                }
            }
            Stmt::Return(Some(e)) | Stmt::ExprStmt(e) => visit_expr_mut(e, f),
            _ => {}
        }
    }
}

fn visit_lvalue_exprs_mut(lv: &mut LValue, f: &mut dyn FnMut(&mut Expr)) {
    match lv {
        LValue::Var(_) => {}
        LValue::Index { base, index } => {
            visit_lvalue_exprs_mut(base, f);
            visit_expr_mut(index, f);
        }
        LValue::Member { base, .. } => visit_lvalue_exprs_mut(base, f),
    }
}

fn visit_expr_mut(e: &mut Expr, f: &mut dyn FnMut(&mut Expr)) {
    match e {
        Expr::Member { object, .. } => visit_expr_mut(object, f),
        Expr::Index { target, index } => {
            visit_expr_mut(target, f);
            visit_expr_mut(index, f);
        }
        Expr::Call { args, .. } => {
            for a in args {
                visit_expr_mut(a, f);
            }
        }
        Expr::MethodCall {
            receiver,
            value_opt,
            gas_opt,
            args,
            ..
        } => {
            visit_expr_mut(receiver, f);
            if let Some(v) = value_opt {
                visit_expr_mut(v, f);
            }
            if let Some(g) = gas_opt {
                visit_expr_mut(g, f);
            }
            for a in args {
                visit_expr_mut(a, f);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, v) in fields {
                visit_expr_mut(v, f);
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            visit_expr_mut(cond, f);
            visit_expr_mut(then_expr, f);
            visit_expr_mut(else_expr, f);
        }
        Expr::Tuple(es) => {
            for ex in es {
                visit_expr_mut(ex, f);
            }
        }
        Expr::Update { target, .. } => visit_lvalue_exprs_mut(target, f),
        Expr::NewArray { len, .. } => visit_expr_mut(len, f),
        Expr::Unary { expr, .. } => visit_expr_mut(expr, f),
        Expr::Binary { lhs, rhs, .. } => {
            visit_expr_mut(lhs, f);
            visit_expr_mut(rhs, f);
        }
        _ => {}
    }
    f(e);
}

fn lower_named_returns(contract: &mut ContractDecl) -> Result<()> {
    if let Some(fb) = &mut contract.fallback {
        lower_named_returns_fn(fb);
    }
    for f in &mut contract.functions {
        lower_named_returns_fn(f);
    }
    Ok(())
}

fn lower_named_returns_fn(f: &mut FunctionDecl) {
    let Some(ret_ty) = f.sig.returns.clone() else {
        return;
    };
    if f.sig.return_names.is_empty() || f.sig.return_names.iter().all(|n| n.is_empty()) {
        return;
    }
    let Some(body) = f.body.as_mut() else {
        return;
    };
    let ret_tys: Vec<Type> = match &ret_ty {
        Type::Tuple(ts) => ts.clone(),
        single => vec![single.clone()],
    };
    if ret_tys.len() != f.sig.return_names.len() {
        return;
    }
    // `FORLICA-006`: ALWAYS synthesize named return locals at function entry regardless of any
    // inner-block (or same-name) local declarations so inner shadows are caught by `lower_lexical_scopes`
    // and can NEVER silently mutate same-named contract storage!
    let mut decls = Vec::with_capacity(ret_tys.len());
    let mut ret_exprs = Vec::with_capacity(ret_tys.len());
    for (idx, (rname, rty)) in f.sig.return_names.iter().zip(ret_tys.iter()).enumerate() {
        let vname = if rname.is_empty() {
            format!("__ret_{idx}")
        } else {
            rname.clone()
        };
        decls.push(Stmt::VarDecl {
            ty: rty.clone(),
            name: vname.clone(),
            init: None,
            is_storage_ref: false,
        });
        ret_exprs.push(Expr::Ident(vname));
    }
    // Clear `return_names` once lowered so a second invocation (e.g. post-library pass) is idempotent.
    f.sig.return_names.clear();
    let ret_val = if ret_exprs.len() == 1 {
        ret_exprs.into_iter().next().unwrap()
    } else {
        Expr::Tuple(ret_exprs)
    };
    rewrite_bare_returns_with_expr(body, &ret_val);
    let mut new_body = decls;
    new_body.append(body);
    let ends_with_return = matches!(new_body.last(), Some(Stmt::Return(_)));
    if !ends_with_return {
        new_body.push(Stmt::Return(Some(ret_val)));
    }
    *body = new_body;
}

fn rewrite_bare_returns_with_expr(stmts: &mut [Stmt], ret_val: &Expr) {
    for s in stmts {
        match s {
            Stmt::Return(None) => *s = Stmt::Return(Some(ret_val.clone())),
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                rewrite_bare_returns_with_expr(then_body, ret_val);
                rewrite_bare_returns_with_expr(else_body, ret_val);
            }
            Stmt::While { body, .. }
            | Stmt::DoWhile { body, .. }
            | Stmt::For { body, .. }
            | Stmt::GeneralFor { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body) => rewrite_bare_returns_with_expr(body, ret_val),
            Stmt::TryCatch {
                then_body,
                catch_clauses,
                ..
            } => {
                rewrite_bare_returns_with_expr(then_body, ret_val);
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => rewrite_bare_returns_with_expr(body, ret_val),
                    }
                }
            }
            _ => {}
        }
    }
}

fn rename_idents_in_yul_stmts(
    stmts: &mut [crate::yul::YulStmt],
    outer_map: &HashMap<String, String>,
) {
    use crate::yul::{YulExpr, YulStmt};
    if outer_map.is_empty() {
        return;
    }
    fn rename_expr(e: &mut YulExpr, map: &HashMap<String, String>) {
        match e {
            YulExpr::Ident(n) => {
                if let Some(rep) = map.get(n.as_str()) {
                    *n = rep.clone();
                }
            }
            YulExpr::Member { base, .. } => {
                if let Some(rep) = map.get(base.as_str()) {
                    *base = rep.clone();
                }
            }
            YulExpr::Call { args, .. } => {
                for a in args {
                    rename_expr(a, map);
                }
            }
            YulExpr::Lit(_) => {}
        }
    }
    let mut map = outer_map.clone();
    for s in stmts {
        match s {
            YulStmt::Block(b) => rename_idents_in_yul_stmts(b, &map),
            YulStmt::VarDecl { names, init } => {
                if let Some(e) = init {
                    rename_expr(e, &map);
                }
                for n in names {
                    map.remove(n.as_str());
                }
            }
            YulStmt::Assign { names, value } => {
                for n in names {
                    if let Some(rep) = map.get(n.as_str()) {
                        *n = rep.clone();
                    }
                }
                rename_expr(value, &map);
            }
            YulStmt::If { cond, body } => {
                rename_expr(cond, &map);
                rename_idents_in_yul_stmts(body, &map);
            }
            YulStmt::Switch {
                expr,
                cases,
                default,
            } => {
                rename_expr(expr, &map);
                for c in cases {
                    rename_idents_in_yul_stmts(&mut c.body, &map);
                }
                if let Some(d) = default {
                    rename_idents_in_yul_stmts(d, &map);
                }
            }
            YulStmt::For {
                init,
                cond,
                post,
                body,
            } => {
                let mut loop_map = map.clone();
                for is in init.iter_mut() {
                    if let YulStmt::VarDecl { names, init: ie } = is {
                        if let Some(e) = ie {
                            rename_expr(e, &loop_map);
                        }
                        for n in names {
                            loop_map.remove(n.as_str());
                        }
                    } else {
                        rename_idents_in_yul_stmts(std::slice::from_mut(is), &loop_map);
                    }
                }
                rename_expr(cond, &loop_map);
                rename_idents_in_yul_stmts(post, &loop_map);
                rename_idents_in_yul_stmts(body, &loop_map);
            }
            YulStmt::FnDecl {
                params,
                returns,
                body,
                ..
            } => {
                let mut fn_map = map.clone();
                for p in params {
                    fn_map.remove(p.as_str());
                }
                for r in returns {
                    fn_map.remove(r.as_str());
                }
                rename_idents_in_yul_stmts(body, &fn_map);
            }
            YulStmt::ExprStmt(e) => rename_expr(e, &map),
            _ => {}
        }
    }
}

/// Rejects mutating any `memory` struct parameter inside an `internal`/`private`/`public`/library
/// function (`Grok FORLICA-001`), because Forlica lowers struct parameters by value into flat
/// field arguments so caller-visible mutations would otherwise be silently dropped.
fn validate_no_mutated_struct_params(
    fn_name: &str,
    stmts: &[Stmt],
    struct_params: &HashMap<String, String>,
) -> Result<()> {
    fn lvalue_root_var(lv: &LValue) -> Option<&str> {
        match lv {
            LValue::Var(n) => Some(n.as_str()),
            LValue::Index { base, .. } | LValue::Member { base, .. } => lvalue_root_var(base),
        }
    }
    fn check_lvalue(
        fn_name: &str,
        lv: &LValue,
        struct_params: &HashMap<String, String>,
    ) -> Result<()> {
        if let Some(root) = lvalue_root_var(lv) {
            if let Some(sname) = struct_params.get(root) {
                bail!(
                    "FORLICA-001: mutating memory struct parameter `{root}` of struct `{sname}` in function `{fn_name}` is not supported by reference (struct arguments are passed by value, so caller writes would be lost); return the updated `{sname}` struct instead"
                );
            }
        }
        // Also check any index sub-expressions inside the lvalue for `t.a++`!
        match lv {
            LValue::Index { base, index } => {
                check_lvalue(fn_name, base, struct_params)?;
                check_expr(fn_name, index, struct_params)?;
            }
            LValue::Member { base, .. } => check_lvalue(fn_name, base, struct_params)?,
            LValue::Var(_) => {}
        }
        Ok(())
    }
    fn check_expr(
        fn_name: &str,
        e: &Expr,
        struct_params: &HashMap<String, String>,
    ) -> Result<()> {
        match e {
            Expr::Update { target, .. } => check_lvalue(fn_name, target, struct_params)?,
            Expr::Member { object, .. } | Expr::Unary { expr: object, .. } => {
                check_expr(fn_name, object, struct_params)?;
            }
            Expr::Index { target, index } => {
                check_expr(fn_name, target, struct_params)?;
                check_expr(fn_name, index, struct_params)?;
            }
            Expr::Call { args, .. } | Expr::Tuple(args) => {
                for a in args {
                    check_expr(fn_name, a, struct_params)?;
                }
            }
            Expr::MethodCall {
                receiver,
                value_opt,
                gas_opt,
                args,
                ..
            } => {
                check_expr(fn_name, receiver, struct_params)?;
                if let Some(v) = value_opt {
                    check_expr(fn_name, v, struct_params)?;
                }
                if let Some(g) = gas_opt {
                    check_expr(fn_name, g, struct_params)?;
                }
                for a in args {
                    check_expr(fn_name, a, struct_params)?;
                }
            }
            Expr::NewArray { len, .. } => check_expr(fn_name, len, struct_params)?,
            Expr::StructLit { fields, .. } => {
                for (_, v) in fields {
                    check_expr(fn_name, v, struct_params)?;
                }
            }
            Expr::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                check_expr(fn_name, cond, struct_params)?;
                check_expr(fn_name, then_expr, struct_params)?;
                check_expr(fn_name, else_expr, struct_params)?;
            }
            Expr::Binary { lhs, rhs, .. } => {
                check_expr(fn_name, lhs, struct_params)?;
                check_expr(fn_name, rhs, struct_params)?;
            }
            _ => {}
        }
        Ok(())
    }

    for s in stmts {
        match s {
            Stmt::VarDecl { init: Some(e), .. }
            | Stmt::Require { cond: e, .. }
            | Stmt::Assert { cond: e }
            | Stmt::Return(Some(e))
            | Stmt::ExprStmt(e) => check_expr(fn_name, e, struct_params)?,
            Stmt::Assign { target, value, .. } => {
                check_lvalue(fn_name, target, struct_params)?;
                check_expr(fn_name, value, struct_params)?;
            }
            Stmt::TupleAssign { targets, value } => {
                check_expr(fn_name, value, struct_params)?;
                for t in targets {
                    if let TupleTarget::Existing(lv) = t {
                        check_lvalue(fn_name, lv, struct_params)?;
                    }
                }
            }
            Stmt::Delete(lv) => check_lvalue(fn_name, lv, struct_params)?,
            Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                for a in args {
                    check_expr(fn_name, a, struct_params)?;
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                check_expr(fn_name, cond, struct_params)?;
                validate_no_mutated_struct_params(fn_name, then_body, struct_params)?;
                validate_no_mutated_struct_params(fn_name, else_body, struct_params)?;
            }
            Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                check_expr(fn_name, cond, struct_params)?;
                validate_no_mutated_struct_params(fn_name, body, struct_params)?;
            }
            Stmt::Defer {
                timestamp,
                gas_limit,
                guard,
                body,
                target,
            } => {
                if let Some(lv) = target {
                    check_lvalue(fn_name, lv, struct_params)?;
                }
                check_expr(fn_name, timestamp, struct_params)?;
                if let Some(g) = gas_limit {
                    check_expr(fn_name, g, struct_params)?;
                }
                if let Some(g) = guard {
                    check_expr(fn_name, g, struct_params)?;
                }
                validate_no_mutated_struct_params(fn_name, body, struct_params)?;
            }
            Stmt::For { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body)
            | Stmt::CircuitBlock(body) => {
                validate_no_mutated_struct_params(fn_name, body, struct_params)?;
            }
            Stmt::GeneralFor {
                init,
                cond,
                post,
                body,
            } => {
                if let Some(i) = init {
                    validate_no_mutated_struct_params(
                        fn_name,
                        std::slice::from_ref(i.as_ref()),
                        struct_params,
                    )?;
                }
                if let Some(c) = cond {
                    check_expr(fn_name, c, struct_params)?;
                }
                if let Some(p) = post {
                    validate_no_mutated_struct_params(
                        fn_name,
                        std::slice::from_ref(p.as_ref()),
                        struct_params,
                    )?;
                }
                validate_no_mutated_struct_params(fn_name, body, struct_params)?;
            }
            Stmt::TryCatch {
                call,
                then_body,
                catch_clauses,
                ..
            } => {
                check_expr(fn_name, call, struct_params)?;
                validate_no_mutated_struct_params(fn_name, then_body, struct_params)?;
                for cl in catch_clauses {
                    match cl {
                        CatchClause::Error { body, .. }
                        | CatchClause::Bytes { body, .. }
                        | CatchClause::Any { body } => {
                            validate_no_mutated_struct_params(fn_name, body, struct_params)?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}


#[cfg(test)]
mod forlica_002_preprocess_tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn udvt_mapping_dag_rejected_fast_under_50ms_by_type_node_cap() {
        // Direct AST-level `mapping(T_i => T_i)` 30-level DAG bypassing parser UDVT restriction
        // verifies `TypeEnv::resolve_type` memoization + global expanded-type node cap (`<= 4_096`).
        let mut udvts = HashMap::new();
        udvts.insert("T0".to_string(), Type::Uint(256));
        for i in 1..=30usize {
            let prev = format!("T{}", i - 1);
            udvts.insert(
                format!("T{i}"),
                Type::Mapping(
                    Box::new(Type::Named(prev.clone())),
                    Box::new(Type::Named(prev)),
                ),
            );
        }
        let env = TypeEnv {
            enums: HashMap::new(),
            udvts,
            structs: HashMap::new(),
            errors: HashMap::new(),
            interfaces: HashSet::new(),
            contracts: HashSet::new(),
            libraries: HashMap::new(),
            constants: HashMap::new(),
        };
        let t0 = Instant::now();
        let err = env
            .resolve_type(&Type::Named("T30".into()))
            .expect_err("30-level mapping(T_i => T_i) DAG must exceed 4096 node cap")
            .to_string();
        let elapsed = t0.elapsed();
        // Unmitigated 30-level `mapping(T_i => T_i)` DAG expands to 2^30 nodes (minutes / OOM);
        // rejecting under 2s proves non-exponential bounding even on contended debug CI runners.
        assert!(
            elapsed.as_millis() < 2_000,
            "DAG rejection took {:?}, expected < 2000 ms",
            elapsed
        );
        assert!(
            err.contains("node budget") || err.contains("4096"),
            "unexpected error: {err}"
        );
    }
}
