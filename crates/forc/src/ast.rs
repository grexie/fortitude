//! Forlica (`.for`) Abstract Syntax Tree (`v0.8.0` Solidity `0.8.x` parity).

#[derive(Debug, Clone)]
pub struct SourceUnit {
    pub pragma: Option<String>,
    pub imports: Vec<ImportDecl>,
    pub libraries: Vec<LibraryDecl>,
    pub interfaces: Vec<InterfaceDecl>,
    pub contracts: Vec<ContractDecl>,
    /// File-level declarations (`enum`, `struct`, `error`, `type X is Y`).
    pub enums: Vec<EnumDecl>,
    pub structs: Vec<StructDecl>,
    pub errors: Vec<ErrorDecl>,
    pub udvts: Vec<UserDefinedTypeDecl>,
}

#[derive(Debug, Clone)]
pub struct ImportDecl {
    pub path: String,
    /// Optional selective symbol imports `import {A, B} from "./foo.for";` (original exported names).
    pub symbols: Vec<String>,
    /// Optional symbol alias mappings `import {A as B} from "./foo.sol";` as `(local_alias, original_name)`.
    pub aliases: Vec<(String, String)>,
    /// Optional namespace import `import * as Lib from "./foo.sol";` or `import "./foo.sol" as Lib;`.
    pub namespace: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LibraryDecl {
    pub name: String,
    pub enums: Vec<EnumDecl>,
    pub structs: Vec<StructDecl>,
    pub errors: Vec<ErrorDecl>,
    pub udvts: Vec<UserDefinedTypeDecl>,
    pub constants: Vec<StateVarDecl>,
    pub functions: Vec<FunctionDecl>,
}

#[derive(Debug, Clone)]
pub struct UsingDecl {
    pub library: String,
    /// Specific functions when written `using {LibA.f, LibB.g} for T;` as `(lib_name_opt, fn_name)`,
    /// or empty for whole library `using Lib for T;`.
    pub functions: Vec<(Option<String>, String)>,
    /// `None` means `using Lib for *;`
    pub target_type: Option<Type>,
}

#[derive(Debug, Clone)]
pub struct EnumDecl {
    pub name: String,
    pub variants: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct StructField {
    pub ty: Type,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct StructDecl {
    pub name: String,
    pub fields: Vec<StructField>,
}

#[derive(Debug, Clone)]
pub struct ErrorDecl {
    pub name: String,
    pub params: Vec<Param>,
}

#[derive(Debug, Clone)]
pub struct UserDefinedTypeDecl {
    pub name: String,
    pub underlying: Type,
}

#[derive(Debug, Clone)]
pub struct ModifierDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub struct ModifierInvocation {
    pub name: String,
    pub args: Vec<Expr>,
}

#[derive(Debug, Clone)]
pub struct BaseCtorCall {
    pub base_name: String,
    pub args: Vec<Expr>,
}

#[derive(Debug, Clone)]
pub struct InterfaceDecl {
    pub name: String,
    pub bases: Vec<String>,
    pub enums: Vec<EnumDecl>,
    pub structs: Vec<StructDecl>,
    pub errors: Vec<ErrorDecl>,
    pub udvts: Vec<UserDefinedTypeDecl>,
    pub functions: Vec<FunctionSig>,
    /// Functions directly declared inside this interface (excluding inherited base interfaces),
    /// used to compute the canonical EIP-165 / FRC-165 `interfaceId`.
    pub own_functions: Vec<FunctionSig>,
    pub events: Vec<EventDecl>,
}

#[derive(Debug, Clone)]
pub struct ContractDecl {
    pub name: String,
    pub is_abstract: bool,
    pub bases: Vec<String>,
    /// Inline base constructor arguments in the inheritance header (`contract C is B(7)`).
    pub inline_base_calls: Vec<BaseCtorCall>,
    pub usings: Vec<UsingDecl>,
    pub enums: Vec<EnumDecl>,
    pub structs: Vec<StructDecl>,
    pub errors: Vec<ErrorDecl>,
    pub udvts: Vec<UserDefinedTypeDecl>,
    pub modifiers: Vec<ModifierDecl>,
    pub state_vars: Vec<StateVarDecl>,
    pub events: Vec<EventDecl>,
    pub constructor: Option<ConstructorDecl>,
    pub receive: Option<FunctionDecl>,
    pub fallback: Option<FunctionDecl>,
    pub functions: Vec<FunctionDecl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Void,
    Bool,
    Uint(u16), // 8, 16, 32, 64, 128, 256
    Int(u16),  // 8, 16, 32, 64, 128, 256
    Bytes4,
    Bytes32,
    /// Fixed-size byte array `bytes1`..`bytes31` (stored right-aligned in i64 for <=8B or 32B heap word).
    FixedBytes(u8),
    /// 32-byte global Fortitude contract/account address (`fort1...` Bech32m).
    Address,
    /// Contract-and-chain-bound 40-byte caller tag (`ft1...` Base36: 32B raw tag || 8B SHA3-256 checksum),
    /// verified automatically at ABI entry by Solid VM `verify-tag40` against `(chain_id, this.address)`.
    Tag40,
    /// Raw unverified 40-byte external `tag40` pass-through (designated for another contract).
    Bytes40,
    /// Deprecated legacy 32-byte raw tag (kept for historical contract compatibility).
    Tag32,
    /// FIP-117 deferred execution handle (`32-byte` `defer_id`, default all-zero; supports `.cancel()`).
    Timer,
    /// FIP-114 Level 2 depth-20 KoalaBear Poseidon2 commitment Merkle tree + 64-root ring buffer
    /// + nullifier set + automatic epoch rollover (state variable only).
    NoteSet,
    String,
    Bytes,
    Array(Box<Type>),
    /// Fixed-size array `T[N]`.
    FixedArray(Box<Type>, u32),
    Mapping(Box<Type>, Box<Type>),
    /// Private circuit-only depth-`N` KoalaBear Poseidon2 Merkle authentication path (`merkle20`).
    MerklePath(u8),
    /// User-defined type reference (`Enum`, `Struct`, `UDVT`, `Interface`, `Contract`) resolved in `preprocess`.
    Named(String),
    /// Resolved typed contract/interface handle backed by a 32-byte `tag32` contract address.
    ContractRef(String),
    /// Multiple return tuple `(T1, T2, ...)`.
    Tuple(Vec<Type>),
}

impl Type {
    /// Canonical FIP-4 ABI type name used to compute 4-byte SHA3-256 method selectors.
    pub fn canonical_fip4(&self) -> String {
        match self {
            Type::Void => "void".into(),
            Type::Bool => "bool".into(),
            Type::Uint(8) => "u8".into(),
            Type::Uint(16) => "u16".into(),
            Type::Uint(32) => "u32".into(),
            Type::Uint(64) => "u64".into(),
            Type::Uint(128) => "uint128".into(),
            Type::Uint(256) => "uint256".into(),
            Type::Uint(bits) => format!("uint{bits}"),
            Type::Int(8) => "i8".into(),
            Type::Int(16) => "i16".into(),
            Type::Int(32) => "i32".into(),
            Type::Int(64) => "i64".into(),
            Type::Int(128) => "int128".into(),
            Type::Int(256) => "int256".into(),
            Type::Int(bits) => format!("int{bits}"),
            Type::Bytes4 => "bytes4".into(),
            Type::Bytes32 | Type::Timer => "bytes32".into(),
            Type::NoteSet => "noteset".into(),
            Type::FixedBytes(n) => format!("bytes{n}"),
            Type::Address | Type::ContractRef(_) => "address".into(),
            Type::Tag40 => "tag40".into(),
            Type::Bytes40 => "bytes40".into(),
            Type::Tag32 => "tag32".into(),
            Type::String => "string".into(),
            Type::Bytes => "bytes".into(),
            Type::Array(inner) => format!("{}[]", inner.canonical_fip4()),
            Type::FixedArray(inner, n) => format!("{}[{n}]", inner.canonical_fip4()),
            Type::Mapping(k, v) => {
                format!("mapping({}=>{})", k.canonical_fip4(), v.canonical_fip4())
            }
            Type::MerklePath(d) => format!("merkle{d}"),
            Type::Named(n) => n.clone(),
            Type::Tuple(tys) => {
                let parts: Vec<String> = tys.iter().map(|t| t.canonical_fip4()).collect();
                format!("({})", parts.join(","))
            }
        }
    }

    pub fn is_wide_int(&self) -> bool {
        matches!(self, Type::Uint(72..=256) | Type::Int(72..=256))
    }

    pub fn is_scalar_int(&self) -> bool {
        matches!(
            self,
            Type::Bool
                | Type::Bytes4
                | Type::FixedBytes(1..=8)
                | Type::Uint(8..=64)
                | Type::Int(8..=64)
        )
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Type::Int(_))
    }

    pub fn is_numeric_int(&self) -> bool {
        matches!(self, Type::Uint(_) | Type::Int(_))
    }

    pub fn is_bytes32_like(&self) -> bool {
        matches!(
            self,
            Type::Address
                | Type::Tag32
                | Type::Bytes32
                | Type::Timer
                | Type::ContractRef(_)
                | Type::FixedBytes(9..=32)
        )
    }

    pub fn is_bytes40_like(&self) -> bool {
        matches!(self, Type::Tag40 | Type::Bytes40)
    }

    pub fn is_dynamic(&self) -> bool {
        matches!(self, Type::String | Type::Bytes | Type::Array(_))
    }

    /// Returns `true` if `self` is or transitively contains a circuit-only `merkle20` type (`[LOW-R2]`).
    pub fn contains_merkle_path(&self) -> bool {
        match self {
            Type::MerklePath(_) => true,
            Type::Array(inner) | Type::FixedArray(inner, _) => inner.contains_merkle_path(),
            Type::Mapping(k, v) => k.contains_merkle_path() || v.contains_merkle_path(),
            Type::Tuple(ts) => ts.iter().any(Type::contains_merkle_path),
            _ => false,
        }
    }

    /// Returns `true` if `self` is or transitively contains a state-only `noteset` type.
    pub fn contains_noteset(&self) -> bool {
        match self {
            Type::NoteSet => true,
            Type::Array(inner) | Type::FixedArray(inner, _) => inner.contains_noteset(),
            Type::Mapping(k, v) => k.contains_noteset() || v.contains_noteset(),
            Type::Tuple(ts) => ts.iter().any(Type::contains_noteset),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Visibility {
    External,
    Public,
    Internal,
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutability {
    Mutable,
    View,
    Pure,
    Payable,
}

#[derive(Debug, Clone)]
pub struct Param {
    pub ty: Type,
    pub name: String,
    /// `FIP-114` Level 2: `private` parameter exists ONLY in the client-side ZK-STARK witness
    /// and never appears in on-chain calldata or FIP-4 method selectors.
    pub is_private: bool,
    /// Set when the parameter explicitly specified the `storage` data location (`Grok FORLICA-001`).
    pub is_storage_ref: bool,
}

#[derive(Debug, Clone)]
pub struct StateVarDecl {
    pub ty: Type,
    pub visibility: Visibility,
    pub is_constant: bool,
    pub is_immutable: bool,
    pub name: String,
    pub init: Option<Expr>,
}

impl StateVarDecl {
    /// Returns `true` when this state variable is a `FIP-114` Level 2 `noteset`
    /// (depth-20 KoalaBear Poseidon2 commitment Merkle tree + 64-root ring buffer + nullifier set).
    pub fn is_noteset(&self) -> bool {
        matches!(self.ty, Type::NoteSet)
    }
}

#[derive(Debug, Clone)]
pub struct EventParam {
    pub ty: Type,
    pub indexed: bool,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct EventDecl {
    pub name: String,
    pub params: Vec<EventParam>,
}

#[derive(Debug, Clone)]
pub struct FunctionSig {
    pub name: String,
    pub params: Vec<Param>,
    pub visibility: Visibility,
    pub mutability: Mutability,
    pub returns: Option<Type>,
    /// Named return parameter names (empty string if unnamed), parallel to single/tuple return.
    pub return_names: Vec<String>,
    /// Parallel to single/tuple return types: true when the return explicitly specified `storage` (`Grok FORLICA-001`).
    pub return_storage_refs: Vec<bool>,
    /// `FIP-114` Level 2: `shielded external` function split-compiled into a KoalaBear STARK
    /// circuit (`Fip114Program`) + WASI P2 public settlement wrapper with pinned `verifier_id`.
    pub is_shielded: bool,
    pub is_virtual: bool,
    pub is_override: bool,
    /// Explicit base list from `override(A, B)` (empty for plain `override` or non-override).
    pub override_bases: Vec<String>,
    pub modifiers: Vec<ModifierInvocation>,
}

#[derive(Debug, Clone)]
pub struct ConstructorDecl {
    pub params: Vec<Param>,
    pub base_calls: Vec<BaseCtorCall>,
    pub modifiers: Vec<ModifierInvocation>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub struct FunctionDecl {
    pub sig: FunctionSig,
    /// `None` only for unimplemented `virtual` functions inside an `abstract contract`.
    pub body: Option<Vec<Stmt>>,
}

/// Target of a tuple destructuring assignment `(uint256 a, , bool ok) = foo();`.
#[derive(Debug, Clone)]
pub enum TupleTarget {
    Ignore,
    Decl {
        ty: Type,
        name: String,
        is_storage_ref: bool,
    },
    Existing(LValue),
}

/// Structured `catch` clause on `Stmt::TryCatch` (`FORLICA-004`).
#[derive(Debug, Clone)]
pub enum CatchClause {
    /// `catch Error(string memory reason) { ... }`
    Error {
        var: Option<String>,
        body: Vec<Stmt>,
    },
    /// `catch (bytes memory lowLevelData) { ... }`
    Bytes {
        var: Option<String>,
        body: Vec<Stmt>,
    },
    /// `catch { ... }`
    Any {
        body: Vec<Stmt>,
    },
}

#[derive(Debug, Clone)]
pub enum Stmt {
    VarDecl {
        ty: Type,
        name: String,
        init: Option<Expr>,
        is_storage_ref: bool,
    },
    Assign {
        target: LValue,
        op: AssignOp,
        value: Expr,
    },
    TupleAssign {
        targets: Vec<TupleTarget>,
        value: Expr,
    },
    Require {
        cond: Expr,
        reason: String,
    },
    Assert {
        cond: Expr,
    },
    Revert {
        reason: String,
    },
    RevertCustom {
        name: String,
        args: Vec<Expr>,
    },
    Emit {
        event: String,
        args: Vec<Expr>,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
    },
    /// FIP-117 native deferred execution statement:
    /// `[target = ] defer(timestamp[, gasLimit]) [if (guard)] { body }`
    Defer {
        timestamp: Expr,
        gas_limit: Option<Expr>,
        guard: Option<Expr>,
        body: Vec<Stmt>,
        target: Option<LValue>,
    },
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    DoWhile {
        body: Vec<Stmt>,
        cond: Expr,
    },
    /// Bounded static loop (`for (uint32 i = start; i < end; i += 1)`) for circuit unrolling (`end - start <= 32`).
    For {
        var: String,
        start: u32,
        end: u32,
        body: Vec<Stmt>,
    },
    /// General Solidity `for (init; cond; post) { body }` loop (outside `circuit`).
    GeneralFor {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        post: Option<Box<Stmt>>,
        body: Vec<Stmt>,
    },
    Break,
    Continue,
    Delete(LValue),
    Unchecked(Vec<Stmt>),
    Block(Vec<Stmt>),
    /// Solidity `try IFRC20(addr).transfer(to, amt) returns (bool ok) { ... } catch Error(string memory r) { ... } catch (bytes memory data) { ... } catch { ... }`
    TryCatch {
        call: Expr,
        returns: Vec<Param>,
        then_body: Vec<Stmt>,
        catch_clauses: Vec<CatchClause>,
    },
    /// Modifier body placeholder `_;` (expanded in `preprocess`).
    ModifierPlaceholder,
    /// `FIP-114` Level 2 private circuit block inside a `shielded external` function.
    CircuitBlock(Vec<Stmt>),
    /// Solidity inline Yul assembly block (`assembly { ... }` / `assembly ("memory-safe") { ... }`),
    /// lowered directly to deterministic integer-only Solid IR (WAT).
    Assembly(crate::yul::YulBlock),
    Return(Option<Expr>),
    ExprStmt(Expr),
}

#[derive(Debug, Clone)]
pub enum LValue {
    Var(String),
    Index { base: Box<LValue>, index: Expr },
    Member { base: Box<LValue>, field: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    ModAssign,
    BitAndAssign,
    BitOrAssign,
    BitXorAssign,
    ShlAssign,
    ShrAssign,
}

#[derive(Debug, Clone)]
pub enum Expr {
    IntLit(String),
    BoolLit(bool),
    StrLit(String),
    HexLit(Vec<u8>),
    Ident(String),
    Member {
        object: Box<Expr>,
        field: String,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    Call {
        callee: String,
        args: Vec<Expr>,
    },
    /// General receiver method call: `expr.method{value: v, gas: g}(args...)` (typed contract calls, `using` libs, `arr.push`, etc.)
    MethodCall {
        receiver: Box<Expr>,
        method: String,
        value_opt: Option<Box<Expr>>,
        gas_opt: Option<Box<Expr>>,
        args: Vec<Expr>,
    },
    /// `type(T).min`, `type(T).max`, `type(IFRC20).interfaceId`
    TypeMeta {
        ty: Type,
        member: String,
    },
    /// `new bytes(n)` / `new uint256[](n)` dynamic memory allocation.
    NewArray {
        ty: Type,
        len: Box<Expr>,
    },
    /// Struct literal `Order({maker: a, amount: b})`
    StructLit {
        name: String,
        fields: Vec<(String, Expr)>,
    },
    /// Ternary `cond ? then_expr : else_expr`
    Ternary {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    /// Tuple expression `(a, b, c)`
    Tuple(Vec<Expr>),
    /// Prefix/postfix increment or decrement `++x`, `x++`, `--x`, `x--`
    Update {
        target: Box<LValue>,
        inc: bool,
        prefix: bool,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Neg,
    BitNot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Exp,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
}
