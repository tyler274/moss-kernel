//! Abstract syntax tree for the bounded ZCP Lua 5.2 subset.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// Binary operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    /// `+`
    Add,
    /// `-`
    Sub,
    /// `*`
    Mul,
    /// `/`
    Div,
    /// `%`
    Mod,
    /// `..`
    Concat,
    /// `==`
    Eq,
    /// `~=`
    Neq,
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `>`
    Gt,
    /// `>=`
    Ge,
    /// `and`
    And,
    /// `or`
    Or,
}

/// Unary operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    /// Unary `-`
    Neg,
    /// Logical `not`
    Not,
    /// Length `#`
    Len,
}

/// Assignment left-hand side target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssignTarget {
    /// Variable name `x`.
    Var(String),
    /// Table index `tbl[key]` (covers `tbl.field` desugared to string key).
    Index {
        /// Base expression evaluating to a table.
        table: Expr,
        /// Key expression.
        key: Expr,
    },
}

/// Table constructor entry inside `{ ... }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableEntry {
    /// Positional sequence item (`expr`).
    Positional(Expr),
    /// Keyed entry (`k = v` or `[k] = v`).
    Keyed {
        /// Key expression.
        key: Expr,
        /// Value expression.
        value: Expr,
    },
}

/// Lua expression node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// `nil`
    Nil,
    /// `true` / `false`
    Bool(bool),
    /// Integer literal.
    Int(i64),
    /// String literal.
    Str(String),
    /// Variable lookup.
    Var(String),
    /// Table constructor `{ ... }`.
    Table(Vec<TableEntry>),
    /// Anonymous function expression `function(params) body end`.
    FuncDef {
        /// Formal parameter names.
        params: Vec<String>,
        /// Function body statements.
        body: Vec<Stmt>,
    },
    /// Table indexing `table[key]`.
    Index {
        /// Base expression.
        table: Box<Expr>,
        /// Key expression.
        key: Box<Expr>,
    },
    /// Function call `callee(args...)`.
    Call {
        /// Callee expression.
        callee: Box<Expr>,
        /// Evaluated arguments.
        args: Vec<Expr>,
    },
    /// Unary operation.
    Unary {
        /// Operator.
        op: UnOp,
        /// Operand expression.
        expr: Box<Expr>,
    },
    /// Binary operation.
    Binary {
        /// Operator.
        op: BinOp,
        /// Left operand.
        lhs: Box<Expr>,
        /// Right operand.
        rhs: Box<Expr>,
    },
}

/// Lua statement node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    /// `local name [= expr]`
    Local {
        /// Local variable name.
        name: String,
        /// Optional initializer expression.
        init: Option<Expr>,
    },
    /// `target = expr`
    Assign {
        /// Target variable or table slot.
        target: AssignTarget,
        /// Value expression.
        value: Expr,
    },
    /// `function name(params) body end` (or `local function`).
    FuncDecl {
        /// Whether declared `local`.
        is_local: bool,
        /// Target function name.
        name: String,
        /// Formal parameter names.
        params: Vec<String>,
        /// Body statements.
        body: Vec<Stmt>,
    },
    /// `if cond then body (elseif ...)* [else ...] end`
    If {
        /// Ordered `(condition, branch_body)` pairs.
        branches: Vec<(Expr, Vec<Stmt>)>,
        /// Optional `else` branch body.
        else_body: Option<Vec<Stmt>>,
    },
    /// `while cond do body end`
    While {
        /// Loop condition.
        cond: Expr,
        /// Loop body.
        body: Vec<Stmt>,
    },
    /// `repeat body until cond`
    Repeat {
        /// Loop body.
        body: Vec<Stmt>,
        /// Termination condition.
        cond: Expr,
    },
    /// `for var = start, limit [, step] do body end`
    ForNum {
        /// Loop variable name.
        var: String,
        /// Initial value.
        start: Expr,
        /// Inclusive bound.
        limit: Expr,
        /// Optional step (defaults to `1`).
        step: Option<Expr>,
        /// Loop body.
        body: Vec<Stmt>,
    },
    /// `for key [, val] in iter do body end`
    ForIn {
        /// Key variable name.
        key_var: String,
        /// Optional value variable name.
        val_var: Option<String>,
        /// Iterator expression (`pairs(t)`, `ipairs(t)`, `zfs.list.*(path)`).
        iter: Expr,
        /// Loop body.
        body: Vec<Stmt>,
    },
    /// `return [expr]`
    Return(Option<Expr>),
    /// `break`
    Break,
    /// Expression statement (typically a function call).
    Expr(Expr),
}
