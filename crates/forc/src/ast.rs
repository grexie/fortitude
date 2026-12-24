//! Forlica (`.for`) Abstract Syntax Tree.

#[derive(Debug, Clone)]
pub struct SourceUnit {
    pub pragma: Option<String>,
    pub interfaces: Vec<InterfaceDecl>,
    pub contracts: Vec<ContractDecl>,
}

#[derive(Debug, Clone)]
pub struct InterfaceDecl {
    pub name: String,
    pub functions: Vec<FunctionSig>,
    pub events: Vec<EventDecl>,
}

#[derive(Debug, Clone)]
pub struct ContractDecl {
    pub name: String,
    pub bases: Vec<String>,
    pub state_vars: Vec<StateVarDecl>,
    pub events: Vec<EventDecl>,
    pub constructor: Option<ConstructorDecl>,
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
    Tag32,
    String,
    Bytes,
    Array(Box<Type>),
    Mapping(Box<Type>, Box<Type>),
    /// Private circuit-only depth-`N` KoalaBear Poseidon2 Merkle authentication path (`merkle20`).
    MerklePath(u8),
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
            Type::Bytes32 => "bytes32".into(),
            Type::Tag32 => "tag32".into(),
            Type::String => "string".into(),
            Type::Bytes => "bytes".into(),
            Type::Array(inner) => format!("{}[]", inner.canonical_fip4()),
            Type::Mapping(k, v) => format!("mapping({}=>{})", k.canonical_fip4(), v.canonical_fip4()),
            Type::MerklePath(d) => format!("merkle{d}"),
        }
    }

    pub fn is_wide_int(&self) -> bool {
        matches!(self, Type::Uint(128 | 256) | Type::Int(128 | 256))
    }

    pub fn is_scalar_int(&self) -> bool {
        matches!(
            self,
            Type::Bool
                | Type::Bytes4
                | Type::Uint(8 | 16 | 32 | 64)
                | Type::Int(8 | 16 | 32 | 64)
        )
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Type::Int(_))
    }

    pub fn is_bytes32_like(&self) -> bool {
        matches!(self, Type::Tag32 | Type::Bytes32)
    }

    pub fn is_dynamic(&self) -> bool {
        matches!(self, Type::String | Type::Bytes | Type::Array(_))
    }

    /// Returns `true` if `self` is or transitively contains a circuit-only `merkle20` type (`[LOW-R2]`).
    pub fn contains_merkle_path(&self) -> bool {
        match self {
            Type::MerklePath(_) => true,
            Type::Array(inner) => inner.contains_merkle_path(),
            Type::Mapping(k, v) => k.contains_merkle_path() || v.contains_merkle_path(),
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
}

#[derive(Debug, Clone)]
pub struct StateVarDecl {
    pub ty: Type,
    pub visibility: Visibility,
    pub is_constant: bool,
    /// `FIP-114` Level 2: `shielded mapping(K => V)` lowers to a depth-20 KoalaBear Poseidon2
    /// commitment Merkle tree + historical valid-roots set + nullifier registry (never plaintext!).
    pub is_shielded: bool,
    pub name: String,
    pub init: Option<Expr>,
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
    /// `FIP-114` Level 2: `shielded external` function split-compiled into a KoalaBear STARK
    /// circuit (`Fip114Program`) + WASI P2 public settlement wrapper with pinned `verifier_id`.
    pub is_shielded: bool,
}

#[derive(Debug, Clone)]
pub struct ConstructorDecl {
    pub params: Vec<Param>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub struct FunctionDecl {
    pub sig: FunctionSig,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    VarDecl {
        ty: Type,
        name: String,
        init: Option<Expr>,
    },
    Assign {
        target: LValue,
        op: AssignOp,
        value: Expr,
    },
    Require {
        cond: Expr,
        reason: String,
    },
    Revert {
        reason: String,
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
    While {
        cond: Expr,
        body: Vec<Stmt>,
    },
    /// Bounded static loop (`for (uint32 i = start; i < end; i += 1)`) for circuit unrolling (`end - start <= 32`).
    For {
        var: String,
        start: u32,
        end: u32,
        body: Vec<Stmt>,
    },
    /// `FIP-114` Level 2 private circuit block inside a `shielded external` function.
    CircuitBlock(Vec<Stmt>),
    Return(Option<Expr>),
    ExprStmt(Expr),
}

#[derive(Debug, Clone)]
pub enum LValue {
    Var(String),
    Index { base: Box<LValue>, index: Expr },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
}

#[derive(Debug, Clone)]
pub enum Expr {
    IntLit(String),
    BoolLit(bool),
    StrLit(String),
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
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
