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
    if let Some(p) = source_path {
        if let Ok(canon) = std::fs::canonicalize(p) {
            visited.insert(canon);
        }
    }
    let base_dir = source_path.and_then(|p| p.parent()).map(Path::to_path_buf);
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
        load_import_file(&imp, base_dir.as_deref(), include_dirs, &mut visited, &mut merged)?;
    }
    merge_unit(&mut merged, unit);
    Ok(merged)
}

fn resolve_import_path(
    imp_path: &str,
    base_dir: Option<&Path>,
    include_dirs: &[PathBuf],
) -> Result<PathBuf> {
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
    if let Some(dir) = base_dir {
        if let Some(found) = try_candidates(dir.join(imp_path)) {
            return Ok(found);
        }
    }
    for inc in include_dirs {
        if let Some(found) = try_candidates(inc.join(imp_path)) {
            return Ok(found);
        }
    }
    if let Some(found) = try_candidates(PathBuf::from(imp_path)) {
        return Ok(found);
    }
    bail!(
        "could not resolve import `{imp_path}` (.for or .sol; pass `-I <dir>` to add include search paths)"
    )
}

fn load_import_file(
    imp: &ImportDecl,
    base_dir: Option<&Path>,
    include_dirs: &[PathBuf],
    visited: &mut HashSet<PathBuf>,
    out: &mut SourceUnit,
) -> Result<()> {
    let resolved = resolve_import_path(&imp.path, base_dir, include_dirs)?;
    let canon = std::fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
    let first_visit = visited.insert(canon.clone());
    if !first_visit && imp.aliases.is_empty() {
        return Ok(()); // Already imported (guards diamond & cyclic imports cleanly)
    }
    let text = std::fs::read_to_string(&canon)
        .map_err(|e| anyhow!("failed to read imported file `{}`: {e}", canon.display()))?;
    let mut sub = parser::parse(&text)?;
    let sub_dir = canon.parent().map(Path::to_path_buf);
    let sub_imports = std::mem::take(&mut sub.imports);
    if first_visit {
        for child in sub_imports {
            load_import_file(&child, sub_dir.as_deref(), include_dirs, visited, out)?;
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
    if !imp.symbols.is_empty() {
        let mut wanted: HashSet<&str> = imp.symbols.iter().map(String::as_str).collect();
        for (alias, _) in &imp.aliases {
            wanted.insert(alias.as_str());
        }
        sub.libraries.retain(|x| wanted.contains(x.name.as_str()));
        sub.interfaces.retain(|x| wanted.contains(x.name.as_str()));
        sub.contracts.retain(|x| wanted.contains(x.name.as_str()));
        sub.enums.retain(|x| wanted.contains(x.name.as_str()));
        sub.structs.retain(|x| wanted.contains(x.name.as_str()));
        sub.errors.retain(|x| wanted.contains(x.name.as_str()));
        sub.udvts.retain(|x| wanted.contains(x.name.as_str()));
    }
    merge_unit(out, sub);
    Ok(())
}

fn merge_unit(dst: &mut SourceUnit, src: SourceUnit) {
    for l in src.libraries {
        if !dst.libraries.iter().any(|x| x.name == l.name) {
            dst.libraries.push(l);
        }
    }
    for i in src.interfaces {
        if !dst.interfaces.iter().any(|x| x.name == i.name) {
            dst.interfaces.push(i);
        }
    }
    for c in src.contracts {
        if !dst.contracts.iter().any(|x| x.name == c.name) {
            dst.contracts.push(c);
        }
    }
    for e in src.enums {
        if !dst.enums.iter().any(|x| x.name == e.name) {
            dst.enums.push(e);
        }
    }
    for s in src.structs {
        if !dst.structs.iter().any(|x| x.name == s.name) {
            dst.structs.push(s);
        }
    }
    for er in src.errors {
        if !dst.errors.iter().any(|x| x.name == er.name) {
            dst.errors.push(er);
        }
    }
    for u in src.udvts {
        if !dst.udvts.iter().any(|x| x.name == u.name) {
            dst.udvts.push(u);
        }
    }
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
    let env = TypeEnv::build(unit, &contract)?;

    // 5. Resolve types across interfaces & target contract (Named -> Enum/UDVT/ContractRef/Struct)
    for iface in &mut unit.interfaces {
        resolve_interface_types(iface, &env)?;
    }
    resolve_contract_types(&mut contract, &env)?;

    // 5b. Lower Solidity named return parameters (`returns (uint256 res) { res = ...; }`)
    lower_named_returns(&mut contract)?;

    // 6. Expand modifiers on functions & constructor
    expand_contract_modifiers(&mut contract)?;

    // 7. Rewrite enums, UDVTs, `type(T).*`, custom errors, and compile-time constants
    //    (run BEFORE library desugaring so `UDVT.unwrap(x).libMethod(...)` resolves its underlying type!)
    lower_enums_udvts_meta_and_constants(unit, &mut contract, &env)?;

    // 8. Desugar `library` & `using ... for` calls into mangled internal functions
    desugar_libraries(unit, &mut contract, &env)?;

    // 8b. Lower named return parameters on any inlined library functions as well
    lower_named_returns(&mut contract)?;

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
    let mut modifiers: BTreeMap<String, ModifierDecl> = BTreeMap::new();
    let mut state_vars: Vec<StateVarDecl> = Vec::new();
    let mut events: Vec<EventDecl> = Vec::new();
    let mut receive: Option<FunctionDecl> = None;
    let mut fallback: Option<FunctionDecl> = None;

    // Track per-function override chain: fn_name -> Vec<(defining_contract, FunctionDecl)>
    let mut fn_chains: BTreeMap<String, Vec<(String, FunctionDecl)>> = BTreeMap::new();
    let mut fn_order: Vec<String> = Vec::new();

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
            modifiers.insert(m.name.clone(), m.clone());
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
        if let Some(rc) = &c.receive {
            receive = Some(rc.clone());
        }
        if let Some(fb) = &c.fallback {
            fallback = Some(fb.clone());
        }
        for f in &c.functions {
            let entry = fn_chains.entry(f.sig.name.clone()).or_insert_with(|| {
                fn_order.push(f.sig.name.clone());
                Vec::new()
            });
            if let Some((prev_c, prev_f)) = entry.last() {
                if !prev_f.sig.is_virtual && prev_f.body.is_some() {
                    bail!(
                        "function `{}` in `{}` overrides `{}` in `{prev_c}` which is not marked `virtual`",
                        f.sig.name,
                        cname,
                        prev_f.sig.name
                    );
                }
                if !f.sig.is_override {
                    bail!(
                        "function `{}` in `{}` overrides `{prev_c}.{}` and must be marked `override`",
                        f.sig.name,
                        cname,
                        prev_f.sig.name
                    );
                }
            }
            entry.push((cname.clone(), f.clone()));
        }
    }

    // Build final functions list + mangled `__super_<Base>_<fn>` helpers for overridden methods
    let mut final_fns = Vec::new();
    for fname in fn_order {
        let chain = fn_chains.remove(&fname).unwrap();
        let len = chain.len();
        for (idx, (cname, mut fdecl)) in chain.into_iter().enumerate() {
            let is_most_derived = idx + 1 == len;
            // Rewrite `super.X(...)` inside `fdecl.body` to the immediately preceding implementation!
            if let Some(body) = &mut fdecl.body {
                if idx > 0 {
                    // Find previous contract in `lin` before `cname` that implemented any method called via `super.`
                    rewrite_super_calls_in_stmts(body, cname.as_str(), &lin, &contracts_map);
                } else {
                    rewrite_super_calls_in_stmts(body, cname.as_str(), &lin, &contracts_map);
                }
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

    // Flatten constructors: run base constructors in base-to-derived order before derived constructor!
    let mut ctor_body = Vec::new();
    let derived_ctor = target.constructor.clone();
    let base_arg_map: HashMap<String, Vec<Expr>> = derived_ctor
        .as_ref()
        .map(|c| {
            c.base_calls
                .iter()
                .map(|bc| (bc.base_name.clone(), bc.args.clone()))
                .collect()
        })
        .unwrap_or_default();
    let mods_hash: HashMap<String, ModifierDecl> =
        modifiers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let mut bmod_counter = 0usize;

    for cname in &lin {
        if cname == &target.name {
            continue;
        }
        if let Some(bctor) = &contracts_map[cname].constructor {
            let provided_args = base_arg_map.get(cname).cloned().unwrap_or_default();
            if provided_args.len() != bctor.params.len() {
                bail!(
                    "contract `{}` must pass {} argument(s) to base constructor `{cname}` (got {})",
                    target.name,
                    bctor.params.len(),
                    provided_args.len()
                );
            }
            // Bind base constructor parameters as hygienic locals in an isolated block
            let mut block = Vec::new();
            let mut rename_map = HashMap::new();
            for (p, arg) in bctor.params.iter().zip(provided_args.into_iter()) {
                let fresh = format!("__bctor_{cname}_{}", p.name);
                rename_map.insert(p.name.clone(), fresh.clone());
                block.push(Stmt::VarDecl {
                    ty: p.ty.clone(),
                    name: fresh,
                    init: Some(arg),
                });
            }
            let mut bbody = bctor.body.clone();
            rename_idents_in_stmts(&mut bbody, &rename_map);
            // `[COMP-H05]` Preserve base constructor modifiers during inheritance flattening!
            if !bctor.modifiers.is_empty() {
                let mut bmods = bctor.modifiers.clone();
                for m in &mut bmods {
                    for a in &mut m.args {
                        rename_idents_in_expr(a, &rename_map);
                    }
                }
                bbody = apply_modifiers(bbody, &bmods, &mods_hash, &mut bmod_counter, None)?;
            }
            block.extend(bbody);
            ctor_body.push(Stmt::Block(block));
        }
    }

    let final_ctor = match derived_ctor {
        Some(mut dc) => {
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
        usings,
        enums,
        structs,
        errors,
        udvts,
        modifiers: modifiers.into_values().collect(),
        state_vars,
        events,
        constructor: final_ctor,
        receive,
        fallback,
        functions: final_fns,
    })
}

fn rewrite_super_calls_in_stmts(
    stmts: &mut [Stmt],
    current_contract: &str,
    lin_base_to_derived: &[String],
    contracts: &HashMap<String, ContractDecl>,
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
                return Some(format!("__super_{prev_c}_{method}"));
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
            }
        }
    });
}

// ---------------------------------------------------------------------------
// 3. Type Environment & Type Resolution
// ---------------------------------------------------------------------------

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
        Ok(match ty {
            Type::Named(name) => {
                if self.enums.contains_key(name) {
                    Type::Uint(8)
                } else if let Some(u) = self.udvts.get(name) {
                    self.resolve_type(u)?
                } else if self.interfaces.contains(name) || self.contracts.contains(name) {
                    Type::ContractRef(name.clone())
                } else if self.structs.contains_key(name) {
                    Type::Named(name.clone())
                } else {
                    bail!("unknown type `{name}`");
                }
            }
            Type::Array(inner) => Type::Array(Box::new(self.resolve_type(inner)?)),
            Type::FixedArray(inner, n) => Type::FixedArray(Box::new(self.resolve_type(inner)?), *n),
            Type::Mapping(k, v) => Type::Mapping(
                Box::new(self.resolve_type(k)?),
                Box::new(self.resolve_type(v)?),
            ),
            Type::Tuple(ts) => {
                let mut out = Vec::with_capacity(ts.len());
                for t in ts {
                    out.push(self.resolve_type(t)?);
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
    for ev in &mut iface.events {
        for p in &mut ev.params {
            p.ty = env.resolve_type(&p.ty)?;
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
                catch_err_body,
                catch_any_body,
                ..
            } => {
                for p in returns {
                    p.ty = env.resolve_type(&p.ty)?;
                }
                resolve_stmts_types(then_body, env)?;
                resolve_stmts_types(catch_err_body, env)?;
                resolve_stmts_types(catch_any_body, env)?;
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
    let mut counter = 0usize;

    if let Some(ctor) = &mut contract.constructor {
        let invs = std::mem::take(&mut ctor.modifiers);
        ctor.body = apply_modifiers(ctor.body.clone(), &invs, &mods, &mut counter, None)?;
    }
    if let Some(rc) = &mut contract.receive {
        let invs = std::mem::take(&mut rc.sig.modifiers);
        if !invs.is_empty() {
            if let Some(body) = rc.body.take() {
                rc.body = Some(apply_modifiers(body, &invs, &mods, &mut counter, None)?);
            }
        }
    }
    if let Some(fb) = &mut contract.fallback {
        let invs = std::mem::take(&mut fb.sig.modifiers);
        if !invs.is_empty() {
            if let Some(body) = fb.body.take() {
                let rty = fb.sig.returns.clone();
                fb.body = Some(apply_modifiers(body, &invs, &mods, &mut counter, rty.as_ref())?);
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
            f.body = Some(apply_modifiers(body, &invs, &mods, &mut counter, rty.as_ref())?);
        }
    }
    Ok(())
}

fn has_epilogue_after_placeholder(stmts: &[Stmt]) -> bool {
    for (idx, s) in stmts.iter().enumerate() {
        match s {
            Stmt::ModifierPlaceholder => {
                if idx + 1 < stmts.len() {
                    return true;
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                let in_branch = contains_placeholder(then_body) || contains_placeholder(else_body);
                if in_branch && idx + 1 < stmts.len() {
                    return true;
                }
                if has_epilogue_after_placeholder(then_body)
                    || has_epilogue_after_placeholder(else_body)
                {
                    return true;
                }
            }
            Stmt::Block(b) => {
                if contains_placeholder(b) && idx + 1 < stmts.len() {
                    return true;
                }
                if has_epilogue_after_placeholder(b) {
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
                catch_err_var,
                catch_err_body,
                catch_any_body,
            } => {
                let (tb, r1) = rewrite_returns_for_epilogue(then_body, ret_var, in_loop)?;
                let (eb, r2) = rewrite_returns_for_epilogue(catch_err_body, ret_var, in_loop)?;
                let (ab, r3) = rewrite_returns_for_epilogue(catch_any_body, ret_var, in_loop)?;
                saw_return |= r1 || r2 || r3;
                out.push(Stmt::TryCatch {
                    call,
                    returns,
                    then_body: tb,
                    catch_err_var,
                    catch_err_body: eb,
                    catch_any_body: ab,
                });
            }
            other => out.push(other),
        }
    }
    Ok((out, saw_return))
}

fn apply_modifiers(
    mut inner_body: Vec<Stmt>,
    invs: &[ModifierInvocation],
    mods: &HashMap<String, ModifierDecl>,
    counter: &mut usize,
    ret_ty: Option<&Type>,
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
            });
        }
        let mut mbody = m.body.clone();
        rename_idents_in_stmts(&mut mbody, &rename);

        // `[COMP-H05]` If the modifier has an epilogue after `_;` (e.g. `nonReentrant` clearing `_entered = false`),
        // capture `return` statements via a single-iteration `do { ... } while (false)` so the epilogue ALWAYS runs!
        let has_epilogue = has_epilogue_after_placeholder(&mbody);
        if has_epilogue {
            let ret_var = ret_ty.map(|_| format!("__mod_ret_{id}"));
            let (rewritten_inner, saw_ret) =
                rewrite_returns_for_epilogue(inner_body.clone(), ret_var.as_deref(), false)?;
            if saw_ret {
                if let (Some(rt), Some(rv)) = (ret_ty, ret_var.as_ref()) {
                    wrapper.push(Stmt::VarDecl {
                        ty: rt.clone(),
                        name: rv.clone(),
                        init: None,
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

        let expanded = splice_placeholder(mbody, &inner_body)?;
        wrapper.extend(expanded);
        inner_body = vec![Stmt::Block(wrapper)];
    }
    Ok(inner_body)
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
            | Stmt::GeneralFor { body: b, .. } => {
                if contains_placeholder(b) {
                    return true;
                }
            }
            Stmt::TryCatch {
                then_body,
                catch_err_body,
                catch_any_body,
                ..
            } => {
                if contains_placeholder(then_body)
                    || contains_placeholder(catch_err_body)
                    || contains_placeholder(catch_any_body)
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
                catch_err_var,
                catch_err_body,
                catch_any_body,
            } => out.push(Stmt::TryCatch {
                call,
                returns,
                then_body: splice_placeholder(then_body, replacement)?,
                catch_err_var,
                catch_err_body: splice_placeholder(catch_err_body, replacement)?,
                catch_any_body: splice_placeholder(catch_any_body, replacement)?,
            }),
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

    let ensure_lib_fn = |imported: &mut BTreeMap<String, FunctionDecl>,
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
            }
            if let Some(r) = &mut cloned.sig.returns {
                *r = env.resolve_type(r)?;
            }
            if let Some(b) = &mut cloned.body {
                resolve_stmts_types(b, env)?;
                // `[COMP-H04]` Lower enums, UDVTs, `type(T).*`, custom errors, and constants inside library bodies!
                let mut shadowed: HashSet<String> = cloned
                    .sig
                    .params
                    .iter()
                    .map(|p| p.name.clone())
                    .collect();
                collect_local_names_in_stmts(b, &mut shadowed);
                lower_stmts_enums_udvts_meta(unit, b, env, &shadowed)?;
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

    // Build state var type map for `using` type matching
    let mut sv_types: HashMap<String, Type> = HashMap::new();
    for sv in &contract.state_vars {
        sv_types.insert(sv.name.clone(), sv.ty.clone());
    }
    let usings = contract.usings.clone();

    let rewrite_block = |stmts: &mut [Stmt],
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
                            if u.target_type.as_ref().is_none_or(|t| t == recv_ty)
                                && (u.functions.is_empty()
                                    || u.functions.iter().any(|fnm| fnm == method))
                            {
                                match ensure_lib_fn(imported, &u.library, method) {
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
            // Case B: Chained `expr.fn(args...)` parsed as `Expr::MethodCall` matching `using Lib for *` / `T`
            if let Expr::MethodCall {
                receiver,
                method,
                value_opt,
                args,
            } = e
            {
                if value_opt.is_none() {
                    let recv_ty = quick_infer_type(receiver, &locals, &sv_types);
                    for u in &usings {
                        let ty_match = match (&u.target_type, &recv_ty) {
                            (None, _) => true,
                            (Some(ut), Some(rt)) => ut == rt,
                            _ => false,
                        };
                        if ty_match
                            && (u.functions.is_empty()
                                || u.functions.iter().any(|fnm| fnm == method.as_str()))
                        {
                            match ensure_lib_fn(imported, &u.library, method) {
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
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. Enums, UDVTs, `type(T).*`, Custom Errors, Compile-Time Constants
// ---------------------------------------------------------------------------

fn lower_stmts_enums_udvts_meta(
    unit: &SourceUnit,
    stmts: &mut Vec<Stmt>,
    env: &TypeEnv,
    shadowed: &HashSet<String>,
) -> Result<()> {
    lower_custom_errors_in_stmts(stmts, &env.errors)?;
    let mut err: Option<anyhow::Error> = None;
    visit_stmts_exprs_mut(stmts, &mut |e| {
        if err.is_none() {
            if let Err(er) = rewrite_enum_udvt_meta_expr(unit, e, env, shadowed) {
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
            | Stmt::GeneralFor { body, .. }
            | Stmt::Unchecked(body)
            | Stmt::Block(body) => fold_constants_in_assembly_stmts(body, env, outer_shadowed),
            Stmt::TryCatch {
                then_body,
                catch_err_body,
                catch_any_body,
                ..
            } => {
                fold_constants_in_assembly_stmts(then_body, env, outer_shadowed);
                fold_constants_in_assembly_stmts(catch_err_body, env, outer_shadowed);
                fold_constants_in_assembly_stmts(catch_any_body, env, outer_shadowed);
            }
            _ => {}
        }
    }
}

fn const_expr_to_yul_lit(e: &Expr) -> Option<crate::yul::YulLiteral> {
    use crate::yul::YulLiteral;
    match e {
        Expr::IntLit(s) => Some(YulLiteral::Int(s.clone())),
        Expr::BoolLit(b) => Some(YulLiteral::Bool(*b)),
        Expr::StrLit(s) if s.len() <= 32 => Some(YulLiteral::Str(s.clone())),
        Expr::HexLit(b) if b.len() <= 32 => Some(YulLiteral::Hex(b.clone())),
        Expr::Call { callee, args }
            if args.len() == 1
                && matches!(
                    callee.as_str(),
                    "bytes32"
                        | "tag32"
                        | "address"
                        | "uint256"
                        | "uint128"
                        | "uint64"
                        | "uint32"
                        | "uint16"
                        | "uint8"
                        | "bytes4"
                ) =>
        {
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

fn rewrite_enum_udvt_meta_expr(
    unit: &SourceUnit,
    e: &mut Expr,
    env: &TypeEnv,
    shadowed: &HashSet<String>,
) -> Result<()> {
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
                    return Ok(());
                }
                if let Some((_, val)) = env.constants.get(&format!("{obj}.{field}")) {
                    *e = val.clone();
                    return Ok(());
                }
            }
        }
        // UDVT.wrap(x) / UDVT.unwrap(x) -> x; Enum(x) -> uint8(x)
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
                        return Ok(());
                    }
                }
            } else if env.enums.contains_key(callee.as_str()) && args.len() == 1 {
                *callee = "uint8".to_string();
                return Ok(());
            }
        }
        // `type(T).min`, `type(T).max`, `type(IFRC20).interfaceId`
        Expr::TypeMeta { ty, member } => {
            let resolved = env.resolve_type(ty)?;
            let replacement = eval_type_meta(unit, &resolved, member)?;
            *e = replacement;
        }
        // Constant state var folding (`uint256 constant X = ...`)
        // `[COMP-H08]` Never fold when shadowed by a local variable or function parameter!
        Expr::Ident(name) => {
            if !shadowed.contains(name.as_str()) {
                if let Some((_, init_expr)) = env.constants.get(name.as_str()) {
                    if is_pure_constant_expr(init_expr) {
                        *e = init_expr.clone();
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn lower_enums_udvts_meta_and_constants(
    unit: &SourceUnit,
    contract: &mut ContractDecl,
    env: &TypeEnv,
) -> Result<()> {
    let empty_shadow = HashSet::new();

    if let Some(ctor) = &mut contract.constructor {
        let mut shadowed: HashSet<String> = ctor.params.iter().map(|p| p.name.clone()).collect();
        collect_local_names_in_stmts(&ctor.body, &mut shadowed);
        lower_stmts_enums_udvts_meta(unit, &mut ctor.body, env, &shadowed)?;
    }
    if let Some(rc) = &mut contract.receive {
        if let Some(b) = &mut rc.body {
            let mut shadowed: HashSet<String> =
                rc.sig.params.iter().map(|p| p.name.clone()).collect();
            collect_local_names_in_stmts(b, &mut shadowed);
            lower_stmts_enums_udvts_meta(unit, b, env, &shadowed)?;
        }
    }
    if let Some(fb) = &mut contract.fallback {
        if let Some(b) = &mut fb.body {
            let mut shadowed: HashSet<String> =
                fb.sig.params.iter().map(|p| p.name.clone()).collect();
            collect_local_names_in_stmts(b, &mut shadowed);
            lower_stmts_enums_udvts_meta(unit, b, env, &shadowed)?;
        }
    }
    for f in &mut contract.functions {
        if let Some(b) = &mut f.body {
            let mut shadowed: HashSet<String> =
                f.sig.params.iter().map(|p| p.name.clone()).collect();
            collect_local_names_in_stmts(b, &mut shadowed);
            lower_stmts_enums_udvts_meta(unit, b, env, &shadowed)?;
        }
    }
    for sv in &mut contract.state_vars {
        if let Some(init) = &mut sv.init {
            let mut err = None;
            visit_expr_mut(init, &mut |e| {
                if err.is_none() {
                    if let Err(er) = rewrite_enum_udvt_meta_expr(unit, e, env, &empty_shadow) {
                        err = Some(er);
                    }
                }
            });
            if let Some(er) = err {
                return Err(er);
            }
        }
    }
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
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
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
                catch_err_var,
                mut catch_err_body,
                mut catch_any_body,
            } => {
                lower_custom_errors_in_stmts(&mut then_body, errors)?;
                lower_custom_errors_in_stmts(&mut catch_err_body, errors)?;
                lower_custom_errors_in_stmts(&mut catch_any_body, errors)?;
                out.push(Stmt::TryCatch {
                    call,
                    returns,
                    then_body,
                    catch_err_var,
                    catch_err_body,
                    catch_any_body,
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
            Type::Int(8) => Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::IntLit("128".into())),
            }),
            Type::Int(16) => Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::IntLit("32768".into())),
            }),
            Type::Int(32) => Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::IntLit("2147483648".into())),
            }),
            Type::Int(64) => Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::IntLit("9223372036854775808".into())),
            }),
            Type::Int(128) => Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::IntLit("170141183460469231731687303715884105728".into())),
            }),
            Type::Int(256) => Ok(Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::IntLit(
                    "57896044618658097711785492504343953926634992332820282019728792003956564819968"
                        .into(),
                )),
            }),
            _ => bail!("type({:?}).min is only supported on integer types", ty),
        },
        "max" => match ty {
            Type::Uint(8) => Ok(Expr::IntLit("255".into())),
            Type::Uint(16) => Ok(Expr::IntLit("65535".into())),
            Type::Uint(32) => Ok(Expr::IntLit("4294967295".into())),
            Type::Uint(64) => Ok(Expr::IntLit("18446744073709551615".into())),
            Type::Uint(128) => Ok(Expr::IntLit("340282366920938463463374607431768211455".into())),
            Type::Uint(256) => Ok(Expr::IntLit(
                "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
            )),
            Type::Int(8) => Ok(Expr::IntLit("127".into())),
            Type::Int(16) => Ok(Expr::IntLit("32767".into())),
            Type::Int(32) => Ok(Expr::IntLit("2147483647".into())),
            Type::Int(64) => Ok(Expr::IntLit("9223372036854775807".into())),
            Type::Int(128) => Ok(Expr::IntLit("170141183460469231731687303715884105727".into())),
            Type::Int(256) => Ok(Expr::IntLit(
                "0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
            )),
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
            matches!(
                callee.as_str(),
                "uint8" | "uint16" | "uint32" | "uint64" | "uint128" | "uint256"
                    | "int8" | "int16" | "int32" | "int64" | "int128" | "int256"
                    | "bytes4" | "bytes32" | "tag32" | "address"
            ) && args.iter().all(is_pure_constant_expr)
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
    DynArray,
    /// `T[N] arr;` -> `__farr_<arr>: mapping(uint256 => T)` (length constant `N`)
    FixedArray(u32),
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
                        is_shielded: false,
                        name: format!("__sf_{}_{}", sv.name, f.name),
                        init: None,
                    });
                }
                if sv.visibility == Visibility::Public {
                    let ret_tys: Vec<Type> = sdecl.fields.iter().map(|f| f.ty.clone()).collect();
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
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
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
                                is_shielded: false,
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
                                })
                                .collect();
                            let ret_tys: Vec<Type> =
                                sdecl.fields.iter().map(|f| f.ty.clone()).collect();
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
                                    is_shielded: false,
                                    is_virtual: false,
                                    is_override: false,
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
                specials.insert(sv.name.clone(), StorageSpecial::DynArray);
                new_state_vars.push(StateVarDecl {
                    ty: Type::Uint(256),
                    visibility: Visibility::Internal,
                    is_constant: false,
                    is_immutable: false,
                    is_shielded: false,
                    name: format!("__arrlen_{}", sv.name),
                    init: None,
                });
                new_state_vars.push(StateVarDecl {
                    ty: Type::Mapping(Box::new(Type::Uint(256)), elem_ty.clone()),
                    visibility: Visibility::Internal,
                    is_constant: false,
                    is_immutable: false,
                    is_shielded: false,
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
                        }],
                        visibility: Visibility::Internal,
                        mutability: Mutability::View,
                        returns: Some((**elem_ty).clone()),
                        return_names: vec![],
                        is_shielded: false,
                        is_virtual: false,
                        is_override: false,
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
                    synth_getters.push(FunctionDecl {
                        sig: FunctionSig {
                            name: sv.name.clone(),
                            params: vec![Param {
                                ty: Type::Uint(256),
                                name: "idx".into(),
                                is_private: false,
                            }],
                            visibility: Visibility::Public,
                            mutability: Mutability::View,
                            returns: Some((**elem_ty).clone()),
                            return_names: vec![],
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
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
                specials.insert(sv.name.clone(), StorageSpecial::FixedArray(n));
                new_state_vars.push(StateVarDecl {
                    ty: Type::Mapping(Box::new(Type::Uint(256)), elem_ty.clone()),
                    visibility: Visibility::Internal,
                    is_constant: false,
                    is_immutable: false,
                    is_shielded: false,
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
                        }],
                        visibility: Visibility::Internal,
                        mutability: Mutability::View,
                        returns: Some((**elem_ty).clone()),
                        return_names: vec![],
                        is_shielded: false,
                        is_virtual: false,
                        is_override: false,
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
                    synth_getters.push(FunctionDecl {
                        sig: FunctionSig {
                            name: sv.name.clone(),
                            params: vec![Param {
                                ty: Type::Uint(256),
                                name: "idx".into(),
                                is_private: false,
                            }],
                            visibility: Visibility::Public,
                            mutability: Mutability::View,
                            returns: Some((**elem_ty).clone()),
                            return_names: vec![],
                            is_shielded: false,
                            is_virtual: false,
                            is_override: false,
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

    // Rewrite bodies of constructor, fallback, and all functions
    if let Some(ctor) = &mut contract.constructor {
        let mut local_structs = HashMap::new();
        lower_struct_and_array_stmts(&mut ctor.body, &specials, &env.structs, &mut local_structs)?;
    }
    if let Some(rc) = &mut contract.receive {
        if let Some(b) = &mut rc.body {
            let mut local_structs = HashMap::new();
            lower_struct_and_array_stmts(b, &specials, &env.structs, &mut local_structs)?;
        }
    }
    if let Some(fb) = &mut contract.fallback {
        if let Some(b) = &mut fb.body {
            let mut local_structs = HashMap::new();
            lower_struct_and_array_stmts(b, &specials, &env.structs, &mut local_structs)?;
        }
    }
    for f in &mut contract.functions {
        // Also lower struct parameters / struct return types cleanly into tuples!
        let mut expanded_params = Vec::new();
        let mut local_structs = HashMap::new();
        for p in &f.sig.params {
            if let Type::Named(sname) = &p.ty {
                if let Some(sdecl) = env.structs.get(sname) {
                    local_structs.insert(p.name.clone(), sname.clone());
                    for sf in &sdecl.fields {
                        expanded_params.push(Param {
                            ty: sf.ty.clone(),
                            name: format!("__st_{}_{}", p.name, sf.name),
                            is_private: p.is_private,
                        });
                    }
                    continue;
                }
            }
            expanded_params.push(p.clone());
        }
        f.sig.params = expanded_params;
        if let Some(Type::Named(sname)) = &f.sig.returns {
            if let Some(sdecl) = env.structs.get(sname) {
                let tys: Vec<Type> = sdecl.fields.iter().map(|sf| sf.ty.clone()).collect();
                f.sig.returns = Some(if tys.len() == 1 {
                    tys[0].clone()
                } else {
                    Type::Tuple(tys)
                });
            }
        }
        if let Some(b) = &mut f.body {
            lower_struct_and_array_stmts(b, &specials, &env.structs, &mut local_structs)?;
        }
    }

    Ok(())
}

fn lower_struct_and_array_stmts(
    stmts: &mut Vec<Stmt>,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &mut HashMap<String, String>,
) -> Result<()> {
    let mut out = Vec::with_capacity(stmts.len());
    for stmt in stmts.drain(..) {
        match stmt {
            // Local memory struct declaration: `Order memory o = Order(...);` or `Order memory o = orders[id];`
            Stmt::VarDecl {
                ty: Type::Named(ref sname),
                ref name,
                ref init,
            } if structs.contains_key(sname) => {
                let sdecl = &structs[sname];
                local_structs.insert(name.clone(), sname.clone());
                let field_vals = match init {
                    None => vec![None; sdecl.fields.len()],
                    Some(e) => extract_struct_field_exprs(e, sdecl, specials, structs, local_structs)?
                        .into_iter()
                        .map(Some)
                        .collect(),
                };
                for (sf, fv) in sdecl.fields.iter().zip(field_vals.into_iter()) {
                    let mut init_e = fv;
                    if let Some(ref mut expr) = init_e {
                        rewrite_struct_array_expr(expr, specials, structs, local_structs)?;
                    }
                    out.push(Stmt::VarDecl {
                        ty: sf.ty.clone(),
                        name: format!("__st_{name}_{}", sf.name),
                        init: init_e,
                    });
                }
            }
            // Whole-struct assignment: `topOrder = Order(...);` or `orders[id] = o;`
            Stmt::Assign {
                target,
                op: AssignOp::Assign,
                value,
            } if resolve_struct_lvalue(&target, specials, local_structs).is_some() => {
                let (sname, kind) = resolve_struct_lvalue(&target, specials, local_structs).unwrap();
                let sdecl = &structs[&sname];
                let field_vals = extract_struct_field_exprs(&value, sdecl, specials, structs, local_structs)?;
                for (sf, mut fv) in sdecl.fields.iter().zip(field_vals.into_iter()) {
                    rewrite_struct_array_expr(&mut fv, specials, structs, local_structs)?;
                    let flv = build_struct_field_lvalue(&kind, &sf.name, specials, structs, local_structs)?;
                    out.push(Stmt::Assign {
                        target: flv,
                        op: AssignOp::Assign,
                        value: fv,
                    });
                }
            }
            // Storage array `.push(x)` and `.pop()` statements
            Stmt::ExprStmt(Expr::Call { ref callee, ref args })
                if callee.contains('.')
                    && matches!(
                        callee.split_once('.').and_then(|(o, _)| specials.get(o)),
                        Some(StorageSpecial::DynArray)
                    ) =>
            {
                let (arr_name, method) = callee.split_once('.').unwrap();
                let len_id = format!("__arrlen_{arr_name}");
                let data_id = format!("__arrdata_{arr_name}");
                match method {
                    "push" => {
                        if args.len() > 1 {
                            bail!("{arr_name}.push() accepts 0 or 1 argument");
                        }
                        if let Some(val_e) = args.first() {
                            let mut v = val_e.clone();
                            rewrite_struct_array_expr(&mut v, specials, structs, local_structs)?;
                            out.push(Stmt::Assign {
                                target: LValue::Index {
                                    base: Box::new(LValue::Var(data_id)),
                                    index: Expr::Ident(len_id.clone()),
                                },
                                op: AssignOp::Assign,
                                value: v,
                            });
                        } else {
                            // `[COMP-H03]` 0-arg `.push()` MUST zero the slot at `__arrlen` so
                            // stale data from an earlier `delete arr;` cannot resurface!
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
            }
            // `delete structVar;` or `delete structMap[k];` or `delete arr;`
            Stmt::Delete(lv) => {
                if let Some((sname, kind)) = resolve_struct_lvalue(&lv, specials, local_structs) {
                    let sdecl = &structs[&sname];
                    for sf in &sdecl.fields {
                        let flv = build_struct_field_lvalue(&kind, &sf.name, specials, structs, local_structs)?;
                        out.push(Stmt::Delete(flv));
                    }
                } else if let LValue::Var(ref vname) = lv {
                    if matches!(specials.get(vname), Some(StorageSpecial::DynArray)) {
                        out.push(Stmt::Assign {
                            target: LValue::Var(format!("__arrlen_{vname}")),
                            op: AssignOp::Assign,
                            value: Expr::IntLit("0".into()),
                        });
                    } else {
                        out.push(Stmt::Delete(lv));
                    }
                } else {
                    let mut nlv = lv;
                    rewrite_lvalue(&mut nlv, specials, structs, local_structs)?;
                    out.push(Stmt::Delete(nlv));
                }
            }
            // `return structExpr;` -> `return (f0, f1, ...);`
            Stmt::Return(Some(mut expr)) => {
                if let Some(sname) = resolve_struct_expr_name(&expr, specials, structs, local_structs)
                {
                    let sdecl = &structs[&sname];
                    let mut fvals =
                        extract_struct_field_exprs(&expr, sdecl, specials, structs, local_structs)?;
                    for fv in &mut fvals {
                        rewrite_struct_array_expr(fv, specials, structs, local_structs)?;
                    }
                    let tup = if fvals.len() == 1 {
                        fvals.into_iter().next().unwrap()
                    } else {
                        Expr::Tuple(fvals)
                    };
                    out.push(Stmt::Return(Some(tup)));
                } else {
                    rewrite_struct_array_expr(&mut expr, specials, structs, local_structs)?;
                    out.push(Stmt::Return(Some(expr)));
                }
            }
            // `[COMP-H03]` Storage array indexed assignment `arr[idx] op= val`: enforce bounds check!
            Stmt::Assign {
                target: LValue::Index { base, mut index },
                op,
                mut value,
            } if matches!(
                base.as_ref(),
                LValue::Var(n) if matches!(specials.get(n), Some(StorageSpecial::DynArray | StorageSpecial::FixedArray(_)))
            ) => {
                let LValue::Var(arr_name) = *base else { unreachable!() };
                rewrite_struct_array_expr(&mut index, specials, structs, local_structs)?;
                rewrite_struct_array_expr(&mut value, specials, structs, local_structs)?;
                let index = Expr::Call {
                    callee: "uint256".into(),
                    args: vec![index],
                };
                let (data_id, bound_expr) = match specials.get(&arr_name).unwrap() {
                    StorageSpecial::DynArray => (
                        format!("__arrdata_{arr_name}"),
                        Expr::Ident(format!("__arrlen_{arr_name}")),
                    ),
                    StorageSpecial::FixedArray(n) => (
                        format!("__farr_{arr_name}"),
                        Expr::IntLit(n.to_string()),
                    ),
                    _ => unreachable!(),
                };
                out.push(Stmt::Require {
                    cond: Expr::Binary {
                        op: BinaryOp::Lt,
                        lhs: Box::new(index.clone()),
                        rhs: Box::new(bound_expr),
                    },
                    reason: "array index out of bounds".into(),
                });
                out.push(Stmt::Assign {
                    target: LValue::Index {
                        base: Box::new(LValue::Var(data_id)),
                        index,
                    },
                    op,
                    value,
                });
            }
            mut other => {
                // Recurse into sub-blocks & rewrite all expressions / lvalues
                match &mut other {
                    Stmt::VarDecl { init: Some(e), .. } => {
                        rewrite_struct_array_expr(e, specials, structs, local_structs)?;
                    }
                    Stmt::Assign { target, value, .. } => {
                        rewrite_lvalue(target, specials, structs, local_structs)?;
                        rewrite_struct_array_expr(value, specials, structs, local_structs)?;
                    }
                    Stmt::TupleAssign { targets, value } => {
                        for t in targets {
                            if let TupleTarget::Existing(lv) = t {
                                rewrite_lvalue(lv, specials, structs, local_structs)?;
                            }
                        }
                        rewrite_struct_array_expr(value, specials, structs, local_structs)?;
                    }
                    Stmt::Require { cond, .. } | Stmt::Assert { cond } => {
                        rewrite_struct_array_expr(cond, specials, structs, local_structs)?;
                    }
                    Stmt::Emit { args, .. } | Stmt::RevertCustom { args, .. } => {
                        for a in args {
                            rewrite_struct_array_expr(a, specials, structs, local_structs)?;
                        }
                    }
                    Stmt::If {
                        cond,
                        then_body,
                        else_body,
                    } => {
                        rewrite_struct_array_expr(cond, specials, structs, local_structs)?;
                        let mut ls1 = local_structs.clone();
                        let mut ls2 = local_structs.clone();
                        lower_struct_and_array_stmts(then_body, specials, structs, &mut ls1)?;
                        lower_struct_and_array_stmts(else_body, specials, structs, &mut ls2)?;
                    }
                    Stmt::While { cond, body } | Stmt::DoWhile { body, cond } => {
                        rewrite_struct_array_expr(cond, specials, structs, local_structs)?;
                        let mut ls = local_structs.clone();
                        lower_struct_and_array_stmts(body, specials, structs, &mut ls)?;
                    }
                    Stmt::For { body, .. } => {
                        let mut ls = local_structs.clone();
                        lower_struct_and_array_stmts(body, specials, structs, &mut ls)?;
                    }
                    Stmt::GeneralFor {
                        init,
                        cond,
                        post,
                        body,
                    } => {
                        let mut ls = local_structs.clone();
                        if let Some(i) = init {
                            let mut v = vec![(**i).clone()];
                            lower_struct_and_array_stmts(&mut v, specials, structs, &mut ls)?;
                            *i = Box::new(v.into_iter().next().unwrap());
                        }
                        if let Some(c) = cond {
                            rewrite_struct_array_expr(c, specials, structs, &ls)?;
                        }
                        if let Some(p) = post {
                            let mut v = vec![(**p).clone()];
                            lower_struct_and_array_stmts(&mut v, specials, structs, &mut ls)?;
                            *p = Box::new(v.into_iter().next().unwrap());
                        }
                        lower_struct_and_array_stmts(body, specials, structs, &mut ls)?;
                    }
                    Stmt::Unchecked(b) | Stmt::Block(b) => {
                        let mut ls = local_structs.clone();
                        lower_struct_and_array_stmts(b, specials, structs, &mut ls)?;
                    }
                    Stmt::TryCatch {
                        call,
                        then_body,
                        catch_err_body,
                        catch_any_body,
                        ..
                    } => {
                        rewrite_struct_array_expr(call, specials, structs, local_structs)?;
                        let mut ls1 = local_structs.clone();
                        let mut ls2 = local_structs.clone();
                        let mut ls3 = local_structs.clone();
                        lower_struct_and_array_stmts(then_body, specials, structs, &mut ls1)?;
                        lower_struct_and_array_stmts(catch_err_body, specials, structs, &mut ls2)?;
                        lower_struct_and_array_stmts(catch_any_body, specials, structs, &mut ls3)?;
                    }
                    Stmt::ExprStmt(e) => {
                        rewrite_struct_array_expr(e, specials, structs, local_structs)?;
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

fn unwrap_lvalue_indices(lv: &LValue) -> Option<(String, Vec<Expr>)> {
    match lv {
        LValue::Var(n) => Some((n.clone(), vec![])),
        LValue::Index { base, index } => {
            let (root, mut idxs) = unwrap_lvalue_indices(base)?;
            idxs.push(index.clone());
            Some((root, idxs))
        }
        LValue::Member { .. } => None,
    }
}

fn unwrap_expr_indices(e: &Expr) -> Option<(String, Vec<Expr>)> {
    match e {
        Expr::Ident(n) => Some((n.clone(), vec![])),
        Expr::Index { target, index } => {
            let (root, mut idxs) = unwrap_expr_indices(target)?;
            idxs.push((**index).clone());
            Some((root, idxs))
        }
        _ => None,
    }
}

fn resolve_struct_lvalue(
    lv: &LValue,
    specials: &HashMap<String, StorageSpecial>,
    local_structs: &HashMap<String, String>,
) -> Option<(String, StructTargetKind)> {
    let (root, idxs) = unwrap_lvalue_indices(lv)?;
    if idxs.is_empty() {
        if let Some(sn) = local_structs.get(&root) {
            return Some((sn.clone(), StructTargetKind::Local(root)));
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
            let (root, idxs) = unwrap_expr_indices(e)?;
            if idxs.is_empty() {
                if let Some(sn) = local_structs.get(&root) {
                    return Some(sn.clone());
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

fn build_struct_field_lvalue(
    kind: &StructTargetKind,
    field: &str,
    specials: &HashMap<String, StorageSpecial>,
    structs: &HashMap<String, StructDecl>,
    local_structs: &HashMap<String, String>,
) -> Result<LValue> {
    match kind {
        StructTargetKind::Local(name) => Ok(LValue::Var(format!("__st_{name}_{field}"))),
        StructTargetKind::StateVar(name) => Ok(LValue::Var(format!("__sf_{name}_{field}"))),
        StructTargetKind::StateMap(name, idxs) => {
            let mut lv = LValue::Var(format!("__sm_{name}_{field}"));
            for idx in idxs {
                let mut ie = idx.clone();
                rewrite_struct_array_expr(&mut ie, specials, structs, local_structs)?;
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
            if let Some((root, idxs)) = unwrap_expr_indices(e) {
                if idxs.is_empty() {
                    if local_structs.get(&root).map(String::as_str) == Some(sdecl.name.as_str()) {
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
                        let mut out = Vec::with_capacity(sdecl.fields.len());
                        for sf in &sdecl.fields {
                            let mut ex = Expr::Ident(format!("__sm_{root}_{}", sf.name));
                            for idx in &idxs {
                                let mut ie = idx.clone();
                                rewrite_struct_array_expr(&mut ie, specials, structs, local_structs)?;
                                ex = Expr::Index {
                                    target: Box::new(ex),
                                    index: Box::new(ie),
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
) -> Result<()> {
    match lv {
        LValue::Member { base, field } => {
            if let Some((_, kind)) = resolve_struct_lvalue(base, specials, local_structs) {
                *lv = build_struct_field_lvalue(&kind, field, specials, structs, local_structs)?;
            } else {
                bail!("invalid member assignment `.{field}`");
            }
        }
        LValue::Index { base, index } => {
            rewrite_struct_array_expr(index, specials, structs, local_structs)?;
            if let LValue::Var(ref name) = **base {
                match specials.get(name) {
                    Some(StorageSpecial::DynArray) => {
                        *base = Box::new(LValue::Var(format!("__arrdata_{name}")));
                        let prev = std::mem::replace(index, Expr::IntLit("0".into()));
                        *index = Expr::Call {
                            callee: "uint256".into(),
                            args: vec![prev],
                        };
                    }
                    Some(StorageSpecial::FixedArray(_)) => {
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
                rewrite_lvalue(base, specials, structs, local_structs)?;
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
) -> Result<()> {
    // Bottom-up rewrite
    match e {
        Expr::Member { object, field } => {
            // Check struct field read OR storage array `.length` BEFORE recursing on object
            if let Some((root, idxs)) = unwrap_expr_indices(object) {
                if idxs.is_empty() {
                    if let Some(sn) = local_structs.get(&root) {
                        if structs[sn].fields.iter().any(|f| f.name == *field) {
                            *e = Expr::Ident(format!("__st_{root}_{field}"));
                            return Ok(());
                        }
                    }
                    match specials.get(&root) {
                        Some(StorageSpecial::StructVar(sn))
                            if structs[sn].fields.iter().any(|f| f.name == *field) =>
                        {
                            *e = Expr::Ident(format!("__sf_{root}_{field}"));
                            return Ok(());
                        }
                        Some(StorageSpecial::DynArray) if field == "length" => {
                            *e = Expr::Ident(format!("__arrlen_{root}"));
                            return Ok(());
                        }
                        Some(StorageSpecial::FixedArray(n)) if field == "length" => {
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
                            rewrite_struct_array_expr(&mut idx, specials, structs, local_structs)?;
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
            rewrite_struct_array_expr(object, specials, structs, local_structs)?;
        }
        Expr::Index { target, index } => {
            rewrite_struct_array_expr(index, specials, structs, local_structs)?;
            if let Expr::Ident(ref name) = **target {
                // `[COMP-H03]` Route storage `T[]`/`T[N]` reads through bounds-checked internal helpers!
                match specials.get(name) {
                    Some(StorageSpecial::DynArray) => {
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
                    Some(StorageSpecial::FixedArray(_)) => {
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
            rewrite_struct_array_expr(target, specials, structs, local_structs)?;
        }
        Expr::Call { args, .. } => {
            let mut new_args = Vec::with_capacity(args.len());
            for mut a in args.drain(..) {
                if let Some(sn) = resolve_struct_expr_name(&a, specials, structs, local_structs) {
                    let sdecl = &structs[&sn];
                    let mut fvals =
                        extract_struct_field_exprs(&a, sdecl, specials, structs, local_structs)?;
                    for fv in &mut fvals {
                        rewrite_struct_array_expr(fv, specials, structs, local_structs)?;
                    }
                    new_args.extend(fvals);
                } else {
                    rewrite_struct_array_expr(&mut a, specials, structs, local_structs)?;
                    new_args.push(a);
                }
            }
            *args = new_args;
        }
        Expr::MethodCall {
            receiver,
            value_opt,
            args,
            ..
        } => {
            rewrite_struct_array_expr(receiver, specials, structs, local_structs)?;
            if let Some(v) = value_opt {
                rewrite_struct_array_expr(v, specials, structs, local_structs)?;
            }
            for a in args {
                rewrite_struct_array_expr(a, specials, structs, local_structs)?;
            }
        }
        Expr::Ternary {
            cond,
            then_expr,
            else_expr,
        } => {
            rewrite_struct_array_expr(cond, specials, structs, local_structs)?;
            rewrite_struct_array_expr(then_expr, specials, structs, local_structs)?;
            rewrite_struct_array_expr(else_expr, specials, structs, local_structs)?;
        }
        Expr::Tuple(es) => {
            for ex in es {
                rewrite_struct_array_expr(ex, specials, structs, local_structs)?;
            }
        }
        Expr::Update { target, .. } => {
            rewrite_lvalue(target, specials, structs, local_structs)?;
        }
        Expr::Unary { expr, .. } => {
            rewrite_struct_array_expr(expr, specials, structs, local_structs)?;
        }
        Expr::Binary { lhs, rhs, .. } => {
            rewrite_struct_array_expr(lhs, specials, structs, local_structs)?;
            rewrite_struct_array_expr(rhs, specials, structs, local_structs)?;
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
                catch_err_var,
                catch_err_body,
                catch_any_body,
                ..
            } => {
                for p in returns {
                    out.insert(p.name.clone());
                }
                if let Some(ev) = catch_err_var {
                    out.insert(ev.clone());
                }
                collect_local_names_in_stmts(then_body, out);
                collect_local_names_in_stmts(catch_err_body, out);
                collect_local_names_in_stmts(catch_any_body, out);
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
                    if let TupleTarget::Decl { ty, name } = t {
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
                catch_err_body,
                catch_any_body,
                ..
            } => {
                for p in returns {
                    locals.insert(p.name.clone(), p.ty.clone());
                }
                collect_local_types_in_stmts(then_body, locals);
                collect_local_types_in_stmts(catch_err_body, locals);
                collect_local_types_in_stmts(catch_any_body, locals);
            }
            _ => {}
        }
    }
}

fn quick_infer_type(
    e: &Expr,
    locals: &HashMap<String, Type>,
    svs: &HashMap<String, Type>,
) -> Option<Type> {
    match e {
        Expr::Ident(n) => locals.get(n).or_else(|| svs.get(n)).cloned(),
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
                catch_err_body,
                catch_any_body,
                ..
            } => {
                rename_idents_in_expr(call, map);
                rename_idents_in_stmts(then_body, map);
                rename_idents_in_stmts(catch_err_body, map);
                rename_idents_in_stmts(catch_any_body, map);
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
                catch_err_body,
                catch_any_body,
                ..
            } => {
                visit_expr_mut(call, f);
                visit_stmts_exprs_mut(then_body, f);
                visit_stmts_exprs_mut(catch_err_body, f);
                visit_stmts_exprs_mut(catch_any_body, f);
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
            args,
            ..
        } => {
            visit_expr_mut(receiver, f);
            if let Some(v) = value_opt {
                visit_expr_mut(v, f);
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
    let mut existing_locals = HashSet::new();
    for p in &f.sig.params {
        existing_locals.insert(p.name.clone());
    }
    collect_local_names_in_stmts(body, &mut existing_locals);

    // Only activate implicit named-return lowering if at least one return variable is NOT already
    // declared as a local variable in the body (preserves existing Forlica docs/contracts that write
    // `returns (uint256 total)` purely as an ABI doc label and declare `uint256 total = ...;` inside!).
    let mut decls = Vec::new();
    let mut ret_exprs = Vec::new();
    let mut any_synthesized = false;
    for (idx, (rname, rty)) in f.sig.return_names.iter().zip(ret_tys.iter()).enumerate() {
        let vname = if rname.is_empty() {
            format!("__ret_{idx}")
        } else {
            rname.clone()
        };
        if !existing_locals.contains(&vname) {
            decls.push(Stmt::VarDecl {
                ty: rty.clone(),
                name: vname.clone(),
                init: None,
            });
            any_synthesized = true;
        }
        ret_exprs.push(Expr::Ident(vname));
    }
    if !any_synthesized {
        return;
    }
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
                catch_err_body,
                catch_any_body,
                ..
            } => {
                rewrite_bare_returns_with_expr(then_body, ret_val);
                rewrite_bare_returns_with_expr(catch_err_body, ret_val);
                rewrite_bare_returns_with_expr(catch_any_body, ret_val);
            }
            _ => {}
        }
    }
}

fn rename_idents_in_yul_stmts(
    stmts: &mut [crate::yul::YulStmt],
    map: &HashMap<String, String>,
) {
    use crate::yul::{YulExpr, YulStmt};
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
    for s in stmts {
        match s {
            YulStmt::Block(b) => rename_idents_in_yul_stmts(b, map),
            YulStmt::VarDecl { init: Some(e), .. } => rename_expr(e, map),
            YulStmt::Assign { names, value } => {
                for n in names {
                    if let Some(rep) = map.get(n.as_str()) {
                        *n = rep.clone();
                    }
                }
                rename_expr(value, map);
            }
            YulStmt::If { cond, body } => {
                rename_expr(cond, map);
                rename_idents_in_yul_stmts(body, map);
            }
            YulStmt::Switch {
                expr,
                cases,
                default,
            } => {
                rename_expr(expr, map);
                for c in cases {
                    rename_idents_in_yul_stmts(&mut c.body, map);
                }
                if let Some(d) = default {
                    rename_idents_in_yul_stmts(d, map);
                }
            }
            YulStmt::For {
                init,
                cond,
                post,
                body,
            } => {
                rename_idents_in_yul_stmts(init, map);
                rename_expr(cond, map);
                rename_idents_in_yul_stmts(post, map);
                rename_idents_in_yul_stmts(body, map);
            }
            YulStmt::FnDecl { body, .. } => rename_idents_in_yul_stmts(body, map),
            YulStmt::ExprStmt(e) => rename_expr(e, map),
            _ => {}
        }
    }
}
