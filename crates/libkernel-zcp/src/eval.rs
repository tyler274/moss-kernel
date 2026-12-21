//! Bounded evaluator for ZFS Channel Programs (`zfs program` / `ZFS_IOC_CHANNEL_PROGRAM`).
//!
//! Enforces strict instruction, memory, and call-depth budgets on every step,
//! uses checked integer arithmetic (zero panics on divide-by-zero or `i64::MIN / -1`),
//! rejects `zfs.sync.*` in read-only (`-n`) dry-run mode, and guarantees atomic
//! transaction rollback on any error or dry-run invocation.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::ast::{AssignTarget, BinOp, Expr, Stmt, TableEntry, UnOp};
use crate::host::ZcpSyncHost;
use crate::limits::{
    ZCP_MAX_ERROR_BYTES, ZCP_MAX_LOG_LINES, ZcpError, ZcpLimits, ZcpTxDisposition, ZcpUsage,
    decide_tx_disposition,
};
use crate::parser::parse_program;
use crate::value::{ZcpKey, ZcpValue};

/// Result returned from a completed ZCP execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZcpOutcome {
    /// Value returned by the top-level `return` statement (`Nil` if omitted).
    pub value: ZcpValue,
    /// Instruction and peak memory usage recorded during execution.
    pub usage: ZcpUsage,
    /// Messages emitted via `zfs.debug(...)` (bounded by [`ZCP_MAX_LOG_LINES`]).
    pub logs: Vec<String>,
    /// True iff mutations were committed to the host.
    pub committed: bool,
    /// True iff the transaction was rolled back (dry-run or aborted run).
    pub rolled_back: bool,
}

#[derive(Clone, Debug)]
struct Closure {
    params: Vec<String>,
    body: Vec<Stmt>,
}

#[derive(Clone, Debug)]
enum Control {
    Next,
    Break,
    Return(ZcpValue),
}

struct Vm<'a, H: ZcpSyncHost> {
    limits: ZcpLimits,
    usage: ZcpUsage,
    globals: BTreeMap<String, ZcpValue>,
    scopes: Vec<BTreeMap<String, ZcpValue>>,
    functions: Vec<Closure>,
    call_depth: usize,
    logs: Vec<String>,
    host: &'a mut H,
}

impl<'a, H: ZcpSyncHost> Vm<'a, H> {
    fn new(limits: ZcpLimits, args: ZcpValue, host: &'a mut H) -> Result<Self, ZcpError> {
        let mut usage = ZcpUsage::new();
        usage.try_alloc(args.approx_bytes(), limits.mem_limit)?;
        let mut globals = BTreeMap::new();
        globals.insert(String::from("args"), args);
        Ok(Self {
            limits,
            usage,
            globals,
            scopes: Vec::new(),
            functions: Vec::new(),
            call_depth: 0,
            logs: Vec::new(),
            host,
        })
    }

    fn tick(&mut self) -> Result<(), ZcpError> {
        self.usage.consume_instr(self.limits.instr_limit)
    }

    fn charge(&mut self, bytes: usize) -> Result<(), ZcpError> {
        self.usage.try_alloc(bytes, self.limits.mem_limit)
    }

    fn get_var(&self, name: &str) -> ZcpValue {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return v.clone();
            }
        }
        self.globals.get(name).cloned().unwrap_or(ZcpValue::Nil)
    }

    fn set_local(&mut self, name: String, val: ZcpValue) -> Result<(), ZcpError> {
        self.charge(val.approx_bytes())?;
        if let Some(scope) = self.scopes.last_mut() {
            if let Some(old) = scope.insert(name, val) {
                self.usage.release(old.approx_bytes());
            }
        } else if let Some(old) = self.globals.insert(name, val) {
            self.usage.release(old.approx_bytes());
        }
        Ok(())
    }

    fn assign_var(&mut self, name: String, val: ZcpValue) -> Result<(), ZcpError> {
        self.charge(val.approx_bytes())?;
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.get_mut(&name) {
                let old = core::mem::replace(slot, val);
                self.usage.release(old.approx_bytes());
                return Ok(());
            }
        }
        if let Some(old) = self.globals.insert(name, val) {
            self.usage.release(old.approx_bytes());
        }
        Ok(())
    }

    fn eval_block(&mut self, stmts: &[Stmt], new_scope: bool) -> Result<Control, ZcpError> {
        if new_scope {
            self.scopes.push(BTreeMap::new());
        }
        let mut ctrl = Control::Next;
        for stmt in stmts {
            ctrl = self.eval_stmt(stmt)?;
            if !matches!(ctrl, Control::Next) {
                break;
            }
        }
        if new_scope && let Some(scope) = self.scopes.pop() {
            for val in scope.into_values() {
                self.usage.release(val.approx_bytes());
            }
        }
        Ok(ctrl)
    }

    fn eval_stmt(&mut self, stmt: &Stmt) -> Result<Control, ZcpError> {
        self.tick()?;
        match stmt {
            Stmt::Local { name, init } => {
                let val = match init {
                    Some(e) => self.eval_expr(e)?,
                    None => ZcpValue::Nil,
                };
                self.set_local(name.clone(), val)?;
                Ok(Control::Next)
            }
            Stmt::Assign { target, value } => {
                let val = self.eval_expr(value)?;
                match target {
                    AssignTarget::Var(name) => self.assign_var(name.clone(), val)?,
                    AssignTarget::Index { table, key } => {
                        let k = self.eval_expr(key)?;
                        let Some(zkey) = k.to_key() else {
                            return Err(ZcpError::TypeError("invalid table index key"));
                        };
                        self.assign_table_slot(table, zkey, val)?;
                    }
                }
                Ok(Control::Next)
            }
            Stmt::FuncDecl {
                is_local,
                name,
                params,
                body,
            } => {
                let id = self.functions.len();
                self.functions.push(Closure {
                    params: params.clone(),
                    body: body.clone(),
                });
                let val = ZcpValue::Function(id);
                if *is_local {
                    self.set_local(name.clone(), val)?;
                } else {
                    self.assign_var(name.clone(), val)?;
                }
                Ok(Control::Next)
            }
            Stmt::If {
                branches,
                else_body,
            } => {
                for (cond, body) in branches {
                    if self.eval_expr(cond)?.is_truthy() {
                        return self.eval_block(body, true);
                    }
                }
                if let Some(body) = else_body {
                    return self.eval_block(body, true);
                }
                Ok(Control::Next)
            }
            Stmt::While { cond, body } => {
                loop {
                    self.tick()?;
                    if !self.eval_expr(cond)?.is_truthy() {
                        break;
                    }
                    match self.eval_block(body, true)? {
                        Control::Next => {}
                        Control::Break => break,
                        Control::Return(v) => return Ok(Control::Return(v)),
                    }
                }
                Ok(Control::Next)
            }
            Stmt::Repeat { body, cond } => {
                loop {
                    self.tick()?;
                    match self.eval_block(body, true)? {
                        Control::Next => {}
                        Control::Break => break,
                        Control::Return(v) => return Ok(Control::Return(v)),
                    }
                    if self.eval_expr(cond)?.is_truthy() {
                        break;
                    }
                }
                Ok(Control::Next)
            }
            Stmt::ForNum {
                var,
                start,
                limit,
                step,
                body,
            } => {
                let mut cur = expect_int(&self.eval_expr(start)?, "for start must be integer")?;
                let lim = expect_int(&self.eval_expr(limit)?, "for limit must be integer")?;
                let stp = match step {
                    Some(e) => expect_int(&self.eval_expr(e)?, "for step must be integer")?,
                    None => 1,
                };
                if stp == 0 {
                    return Err(ZcpError::RuntimeError {
                        message: String::from("for step cannot be zero"),
                    });
                }
                loop {
                    self.tick()?;
                    if (stp > 0 && cur > lim) || (stp < 0 && cur < lim) {
                        break;
                    }
                    self.scopes.push(BTreeMap::new());
                    self.set_local(var.clone(), ZcpValue::Int(cur))?;
                    let ctrl = self.eval_block(body, false)?;
                    if let Some(scope) = self.scopes.pop() {
                        for val in scope.into_values() {
                            self.usage.release(val.approx_bytes());
                        }
                    }
                    match ctrl {
                        Control::Next => {}
                        Control::Break => break,
                        Control::Return(v) => return Ok(Control::Return(v)),
                    }
                    let Some(next) = cur.checked_add(stp) else {
                        break;
                    };
                    cur = next;
                }
                Ok(Control::Next)
            }
            Stmt::ForIn {
                key_var,
                val_var,
                iter,
                body,
            } => {
                let items = self.eval_iter_items(iter)?;
                for (k, v) in items {
                    self.tick()?;
                    self.scopes.push(BTreeMap::new());
                    self.set_local(key_var.clone(), k)?;
                    if let Some(vn) = val_var {
                        self.set_local(vn.clone(), v)?;
                    }
                    let ctrl = self.eval_block(body, false)?;
                    if let Some(scope) = self.scopes.pop() {
                        for val in scope.into_values() {
                            self.usage.release(val.approx_bytes());
                        }
                    }
                    match ctrl {
                        Control::Next => {}
                        Control::Break => break,
                        Control::Return(rv) => return Ok(Control::Return(rv)),
                    }
                }
                Ok(Control::Next)
            }
            Stmt::Return(expr) => {
                let v = match expr {
                    Some(e) => self.eval_expr(e)?,
                    None => ZcpValue::Nil,
                };
                Ok(Control::Return(v))
            }
            Stmt::Break => Ok(Control::Break),
            Stmt::Expr(expr) => {
                let _ = self.eval_expr(expr)?;
                Ok(Control::Next)
            }
        }
    }

    fn assign_table_slot(
        &mut self,
        table_expr: &Expr,
        key: ZcpKey,
        val: ZcpValue,
    ) -> Result<(), ZcpError> {
        let mut path = Vec::new();
        let mut cur = table_expr;
        let root_name = loop {
            match cur {
                Expr::Var(name) => break name.clone(),
                Expr::Index { table, key: kexpr } => {
                    let kv = self.eval_expr(kexpr)?;
                    let Some(zk) = kv.to_key() else {
                        return Err(ZcpError::TypeError("invalid table index key"));
                    };
                    path.push(zk);
                    cur = table;
                }
                _ => return Err(ZcpError::TypeError("assignment base must be a table")),
            }
        };
        path.reverse();

        let charge_bytes = key
            .approx_bytes()
            .saturating_add(val.approx_bytes())
            .saturating_add(64);
        self.charge(charge_bytes)?;

        let slot = self.lookup_var_mut(&root_name).ok_or(ZcpError::TypeError(
            "attempt to index nil global/local table",
        ))?;
        let mut table_ref = slot;
        for step_key in path {
            let ZcpValue::Table(map) = table_ref else {
                return Err(ZcpError::TypeError("attempt to index non-table value"));
            };
            table_ref = map
                .get_mut(&step_key)
                .ok_or(ZcpError::TypeError("attempt to index nil table field"))?;
        }
        let ZcpValue::Table(map) = table_ref else {
            return Err(ZcpError::TypeError("attempt to index non-table value"));
        };
        if matches!(val, ZcpValue::Nil) {
            if let Some(old) = map.remove(&key) {
                self.usage.release(old.approx_bytes());
            }
            self.usage.release(charge_bytes);
        } else if let Some(old) = map.insert(key, val) {
            self.usage.release(old.approx_bytes());
        }
        Ok(())
    }

    fn lookup_var_mut(&mut self, name: &str) -> Option<&mut ZcpValue> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(v) = scope.get_mut(name) {
                return Some(v);
            }
        }
        self.globals.get_mut(name)
    }

    fn eval_iter_items(&mut self, expr: &Expr) -> Result<Vec<(ZcpValue, ZcpValue)>, ZcpError> {
        if let Expr::Call { callee, args } = expr {
            if let Expr::Var(name) = callee.as_ref() {
                if name == "pairs" && args.len() == 1 {
                    let tbl = self.eval_expr(&args[0])?;
                    let ZcpValue::Table(map) = tbl else {
                        return Err(ZcpError::TypeError("pairs expects a table"));
                    };
                    return Ok(map.into_iter().map(|(k, v)| (k.to_value(), v)).collect());
                }
                if name == "ipairs" && args.len() == 1 {
                    let tbl = self.eval_expr(&args[0])?;
                    let ZcpValue::Table(map) = tbl else {
                        return Err(ZcpError::TypeError("ipairs expects a table"));
                    };
                    let mut out = Vec::new();
                    let mut idx = 1i64;
                    while let Some(v) = map.get(&ZcpKey::Int(idx)) {
                        out.push((ZcpValue::Int(idx), v.clone()));
                        let Some(next) = idx.checked_add(1) else {
                            break;
                        };
                        idx = next;
                    }
                    return Ok(out);
                }
            }
            // Support `zfs.list.*(path)` directly in `for ... in zfs.list.snapshots(ds) do`
            if let Some(list_kind) = extract_zfs_list_kind(callee) {
                if args.len() != 1 {
                    return Err(ZcpError::InvalidArg);
                }
                let path = expect_str(&self.eval_expr(&args[0])?, "dataset path must be string")?;
                let names = match list_kind {
                    ZfsListKind::Children => self.host.list_children(&path)?,
                    ZfsListKind::Snapshots => self.host.list_snapshots(&path)?,
                    ZfsListKind::Bookmarks => self.host.list_bookmarks(&path)?,
                    ZfsListKind::Holds => self.host.list_holds(&path)?,
                };
                return Ok(names
                    .into_iter()
                    .enumerate()
                    .map(|(i, s)| (ZcpValue::Str(s), ZcpValue::Int((i + 1) as i64)))
                    .collect());
            }
        }
        let val = self.eval_expr(expr)?;
        match val {
            ZcpValue::Table(map) => {
                let mut out = Vec::new();
                let mut idx = 1i64;
                while let Some(v) = map.get(&ZcpKey::Int(idx)) {
                    out.push((ZcpValue::Int(idx), v.clone()));
                    let Some(next) = idx.checked_add(1) else {
                        break;
                    };
                    idx = next;
                }
                Ok(out)
            }
            _ => Err(ZcpError::TypeError(
                "for-in expects pairs/ipairs/zfs.list iterator",
            )),
        }
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<ZcpValue, ZcpError> {
        self.tick()?;
        match expr {
            Expr::Nil => Ok(ZcpValue::Nil),
            Expr::Bool(b) => Ok(ZcpValue::Bool(*b)),
            Expr::Int(i) => Ok(ZcpValue::Int(*i)),
            Expr::Str(s) => {
                self.charge(s.len())?;
                Ok(ZcpValue::Str(s.clone()))
            }
            Expr::Var(name) => Ok(self.get_var(name)),
            Expr::Table(entries) => {
                let mut map = BTreeMap::new();
                let mut next_idx = 1i64;
                for entry in entries {
                    self.tick()?;
                    match entry {
                        TableEntry::Positional(e) => {
                            let v = self.eval_expr(e)?;
                            self.charge(v.approx_bytes().saturating_add(64))?;
                            if !matches!(v, ZcpValue::Nil) {
                                map.insert(ZcpKey::Int(next_idx), v);
                            }
                            next_idx = next_idx.checked_add(1).ok_or(ZcpError::RuntimeError {
                                message: String::from("table index overflow"),
                            })?;
                        }
                        TableEntry::Keyed { key, value } => {
                            let k = self.eval_expr(key)?;
                            let v = self.eval_expr(value)?;
                            let Some(zk) = k.to_key() else {
                                return Err(ZcpError::TypeError("invalid table key"));
                            };
                            self.charge(
                                zk.approx_bytes()
                                    .saturating_add(v.approx_bytes())
                                    .saturating_add(64),
                            )?;
                            if matches!(v, ZcpValue::Nil) {
                                map.remove(&zk);
                            } else {
                                map.insert(zk, v);
                            }
                        }
                    }
                }
                Ok(ZcpValue::Table(map))
            }
            Expr::FuncDef { params, body } => {
                let id = self.functions.len();
                self.functions.push(Closure {
                    params: params.clone(),
                    body: body.clone(),
                });
                Ok(ZcpValue::Function(id))
            }
            Expr::Index { table, key } => {
                let t = self.eval_expr(table)?;
                let k = self.eval_expr(key)?;
                let ZcpValue::Table(map) = t else {
                    return Err(ZcpError::TypeError("attempt to index non-table"));
                };
                let Some(zk) = k.to_key() else {
                    return Ok(ZcpValue::Nil);
                };
                Ok(map.get(&zk).cloned().unwrap_or(ZcpValue::Nil))
            }
            Expr::Unary { op, expr } => {
                let v = self.eval_expr(expr)?;
                match op {
                    UnOp::Not => Ok(ZcpValue::Bool(!v.is_truthy())),
                    UnOp::Neg => {
                        let i = expect_int(&v, "unary '-' expects integer")?;
                        i.checked_neg()
                            .map(ZcpValue::Int)
                            .ok_or(ZcpError::DivByZero)
                    }
                    UnOp::Len => v
                        .lua_len()
                        .map(ZcpValue::Int)
                        .ok_or(ZcpError::TypeError("'#' expects string or table")),
                }
            }
            Expr::Binary { op, lhs, rhs } => self.eval_binary(*op, lhs, rhs),
            Expr::Call { callee, args } => self.eval_call(callee, args),
        }
    }

    fn eval_binary(&mut self, op: BinOp, lhs: &Expr, rhs: &Expr) -> Result<ZcpValue, ZcpError> {
        match op {
            BinOp::And => {
                let l = self.eval_expr(lhs)?;
                if !l.is_truthy() {
                    return Ok(l);
                }
                return self.eval_expr(rhs);
            }
            BinOp::Or => {
                let l = self.eval_expr(lhs)?;
                if l.is_truthy() {
                    return Ok(l);
                }
                return self.eval_expr(rhs);
            }
            _ => {}
        }
        let l = self.eval_expr(lhs)?;
        let r = self.eval_expr(rhs)?;
        match op {
            BinOp::Add => Ok(ZcpValue::Int(
                expect_int(&l, "'+' expects integer")?
                    .wrapping_add(expect_int(&r, "'+' expects integer")?),
            )),
            BinOp::Sub => Ok(ZcpValue::Int(
                expect_int(&l, "'-' expects integer")?
                    .wrapping_sub(expect_int(&r, "'-' expects integer")?),
            )),
            BinOp::Mul => Ok(ZcpValue::Int(
                expect_int(&l, "'*' expects integer")?
                    .wrapping_mul(expect_int(&r, "'*' expects integer")?),
            )),
            BinOp::Div => {
                let a = expect_int(&l, "'/' expects integer")?;
                let b = expect_int(&r, "'/' expects integer")?;
                a.checked_div(b)
                    .map(ZcpValue::Int)
                    .ok_or(ZcpError::DivByZero)
            }
            BinOp::Mod => {
                let a = expect_int(&l, "'%' expects integer")?;
                let b = expect_int(&r, "'%' expects integer")?;
                a.checked_rem(b)
                    .map(ZcpValue::Int)
                    .ok_or(ZcpError::DivByZero)
            }
            BinOp::Concat => {
                let ls = value_to_concat_str(&l)?;
                let rs = value_to_concat_str(&r)?;
                let total_len = ls
                    .len()
                    .checked_add(rs.len())
                    .ok_or(ZcpError::MemLimitExceeded)?;
                self.charge(total_len)?;
                let mut out = String::with_capacity(total_len);
                out.push_str(&ls);
                out.push_str(&rs);
                Ok(ZcpValue::Str(out))
            }
            BinOp::Eq => Ok(ZcpValue::Bool(l == r)),
            BinOp::Neq => Ok(ZcpValue::Bool(l != r)),
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let ord = match (&l, &r) {
                    (ZcpValue::Int(a), ZcpValue::Int(b)) => a.cmp(b),
                    (ZcpValue::Str(a), ZcpValue::Str(b)) => a.cmp(b),
                    _ => return Err(ZcpError::TypeError("ordered comparison type mismatch")),
                };
                let ok = match op {
                    BinOp::Lt => ord.is_lt(),
                    BinOp::Le => ord.is_le(),
                    BinOp::Gt => ord.is_gt(),
                    BinOp::Ge => ord.is_ge(),
                    _ => unreachable!(),
                };
                Ok(ZcpValue::Bool(ok))
            }
            BinOp::And | BinOp::Or => unreachable!(),
        }
    }

    fn eval_call(&mut self, callee: &Expr, arg_exprs: &[Expr]) -> Result<ZcpValue, ZcpError> {
        let mut args = Vec::with_capacity(arg_exprs.len());
        for a in arg_exprs {
            args.push(self.eval_expr(a)?);
        }

        // Builtin namespace calls (`zfs.*`, `string.*`, `math.*`, `table.*`, globals)
        if let Some(res) = self.try_call_builtin(callee, &args)? {
            return Ok(res);
        }

        // User-defined function closure
        let fn_val = self.eval_expr(callee)?;
        let ZcpValue::Function(id) = fn_val else {
            return Err(ZcpError::TypeError("attempt to call non-function"));
        };
        let closure = self
            .functions
            .get(id)
            .cloned()
            .ok_or(ZcpError::RuntimeError {
                message: String::from("invalid function reference"),
            })?;
        let next_depth = self
            .call_depth
            .checked_add(1)
            .ok_or(ZcpError::CallDepthExceeded)?;
        if next_depth > self.limits.max_call_depth {
            return Err(ZcpError::CallDepthExceeded);
        }
        self.call_depth = next_depth;
        self.scopes.push(BTreeMap::new());
        for (idx, param) in closure.params.iter().enumerate() {
            let val = args.get(idx).cloned().unwrap_or(ZcpValue::Nil);
            self.set_local(param.clone(), val)?;
        }
        let ctrl = self.eval_block(&closure.body, false);
        if let Some(scope) = self.scopes.pop() {
            for val in scope.into_values() {
                self.usage.release(val.approx_bytes());
            }
        }
        self.call_depth = self.call_depth.saturating_sub(1);
        match ctrl? {
            Control::Return(v) => Ok(v),
            Control::Next | Control::Break => Ok(ZcpValue::Nil),
        }
    }

    fn try_call_builtin(
        &mut self,
        callee: &Expr,
        args: &[ZcpValue],
    ) -> Result<Option<ZcpValue>, ZcpError> {
        // Dotted path extraction (`a.b` or `a.b.c`)
        let mut path = Vec::new();
        let mut cur = callee;
        let ok = loop {
            match cur {
                Expr::Var(name) => {
                    path.push(name.as_str());
                    break true;
                }
                Expr::Index { table, key } => {
                    if let Expr::Str(field) = key.as_ref() {
                        path.push(field.as_str());
                        cur = table;
                    } else {
                        break false;
                    }
                }
                _ => break false,
            }
        };
        if !ok {
            return Ok(None);
        }
        path.reverse();

        let res = match path.as_slice() {
            ["type"] => {
                let v = args.first().unwrap_or(&ZcpValue::Nil);
                ZcpValue::Str(String::from(v.type_name()))
            }
            ["tostring"] => {
                let v = args.first().unwrap_or(&ZcpValue::Nil);
                ZcpValue::Str(v.to_string())
            }
            ["tonumber"] => match args.first() {
                Some(ZcpValue::Int(i)) => ZcpValue::Int(*i),
                Some(ZcpValue::Str(s)) => match s.trim().parse::<i64>() {
                    Ok(i) => ZcpValue::Int(i),
                    Err(_) => ZcpValue::Nil,
                },
                _ => ZcpValue::Nil,
            },
            ["error"] => {
                let msg = args
                    .first()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| String::from("error"));
                return Err(ZcpError::RuntimeError {
                    message: truncate_str(&msg, ZCP_MAX_ERROR_BYTES),
                });
            }
            ["assert"] => {
                let cond = args.first().unwrap_or(&ZcpValue::Nil);
                if !cond.is_truthy() {
                    let msg = args
                        .get(1)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| String::from("assertion failed"));
                    return Err(ZcpError::RuntimeError {
                        message: truncate_str(&msg, ZCP_MAX_ERROR_BYTES),
                    });
                }
                cond.clone()
            }
            ["string", "len"] => {
                let s = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "string.len expects string",
                )?;
                ZcpValue::Int(s.len() as i64)
            }
            ["string", "sub"] => {
                let s = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "string.sub expects string",
                )?;
                let bytes = s.as_bytes();
                let len = bytes.len() as i64;
                let mut i = expect_int(
                    args.get(1).unwrap_or(&ZcpValue::Int(1)),
                    "start must be int",
                )?;
                let mut j = args
                    .get(2)
                    .map(|v| expect_int(v, "end must be int"))
                    .transpose()?
                    .unwrap_or(len);
                if i < 0 {
                    i = len.saturating_add(i).saturating_add(1);
                }
                if j < 0 {
                    j = len.saturating_add(j).saturating_add(1);
                }
                let start = (i.max(1) - 1) as usize;
                let end = j.min(len).max(0) as usize;
                if start >= end || start >= bytes.len() {
                    ZcpValue::Str(String::new())
                } else {
                    let sub = core::str::from_utf8(&bytes[start..end]).map_err(|_| {
                        ZcpError::RuntimeError {
                            message: String::from("string.sub split UTF-8 character"),
                        }
                    })?;
                    self.charge(sub.len())?;
                    ZcpValue::Str(String::from(sub))
                }
            }
            ["string", "find"] => {
                let s = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "string.find expects string",
                )?;
                let needle = expect_str(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "needle must be string",
                )?;
                match s.find(&needle) {
                    Some(pos) => ZcpValue::Int((pos + 1) as i64),
                    None => ZcpValue::Nil,
                }
            }
            ["math", "abs"] => {
                let x = expect_int(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "math.abs expects int",
                )?;
                x.checked_abs()
                    .map(ZcpValue::Int)
                    .ok_or(ZcpError::DivByZero)?
            }
            ["math", "min"] => {
                let a = expect_int(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "math.min expects int",
                )?;
                let b = expect_int(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "math.min expects int",
                )?;
                ZcpValue::Int(a.min(b))
            }
            ["math", "max"] => {
                let a = expect_int(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "math.max expects int",
                )?;
                let b = expect_int(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "math.max expects int",
                )?;
                ZcpValue::Int(a.max(b))
            }
            ["zfs", "debug"] => {
                let msg = args.first().map(|v| v.to_string()).unwrap_or_default();
                let bounded = truncate_str(&msg, ZCP_MAX_ERROR_BYTES);
                if self.logs.len() < ZCP_MAX_LOG_LINES {
                    self.charge(bounded.len())?;
                    self.logs.push(bounded);
                }
                ZcpValue::Nil
            }
            ["zfs", "exists"] => {
                let path = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "zfs.exists expects string",
                )?;
                ZcpValue::Bool(self.host.exists(&path))
            }
            ["zfs", "get_prop"] => {
                let path = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "dataset path must be string",
                )?;
                let prop = expect_str(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "property name must be string",
                )?;
                match self.host.get_prop(&path, &prop)? {
                    Some(v) => {
                        self.charge(v.len())?;
                        ZcpValue::Str(v)
                    }
                    None => ZcpValue::Nil,
                }
            }
            ["zfs", "list", kind] => {
                let path = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "dataset path must be string",
                )?;
                let names = match *kind {
                    "children" => self.host.list_children(&path)?,
                    "snapshots" => self.host.list_snapshots(&path)?,
                    "bookmarks" => self.host.list_bookmarks(&path)?,
                    "holds" => self.host.list_holds(&path)?,
                    _ => return Ok(None),
                };
                let mut map = BTreeMap::new();
                for (idx, s) in names.into_iter().enumerate() {
                    self.charge(s.len().saturating_add(64))?;
                    map.insert(ZcpKey::Int((idx + 1) as i64), ZcpValue::Str(s));
                }
                ZcpValue::Table(map)
            }
            ["zfs", "check", op] => {
                let r = self.call_zfs_op(op, args, true)?;
                ZcpValue::Int(r)
            }
            ["zfs", "sync", op] => {
                if self.limits.read_only {
                    return Err(ZcpError::ReadOnlyViolation);
                }
                let r = self.call_zfs_op(op, args, false)?;
                ZcpValue::Int(r)
            }
            _ => return Ok(None),
        };
        Ok(Some(res))
    }

    fn call_zfs_op(
        &mut self,
        op: &str,
        args: &[ZcpValue],
        check_only: bool,
    ) -> Result<i64, ZcpError> {
        let res = match op {
            "snapshot" => {
                let snap = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "snapshot path must be string",
                )?;
                if check_only {
                    self.host.check_snapshot(&snap)
                } else {
                    self.host.sync_snapshot(&snap)
                }
            }
            "destroy" => {
                let path = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "dataset path must be string",
                )?;
                let defer = args.get(1).is_some_and(ZcpValue::is_truthy);
                if check_only {
                    self.host.check_destroy(&path, defer)
                } else {
                    self.host.sync_destroy(&path, defer)
                }
            }
            "set_prop" => {
                let path = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "dataset path must be string",
                )?;
                let prop = expect_str(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "property name must be string",
                )?;
                let val = expect_str(
                    args.get(2).unwrap_or(&ZcpValue::Nil),
                    "property value must be string",
                )?;
                if check_only {
                    self.host.check_set_prop(&path, &prop, &val)
                } else {
                    self.host.sync_set_prop(&path, &prop, &val)
                }
            }
            "hold" => {
                let snap = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "snapshot path must be string",
                )?;
                let tag = expect_str(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "hold tag must be string",
                )?;
                if check_only {
                    self.host.check_hold(&snap, &tag)
                } else {
                    self.host.sync_hold(&snap, &tag)
                }
            }
            "release" => {
                let snap = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "snapshot path must be string",
                )?;
                let tag = expect_str(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "hold tag must be string",
                )?;
                if check_only {
                    self.host.check_release(&snap, &tag)
                } else {
                    self.host.sync_release(&snap, &tag)
                }
            }
            "bookmark" => {
                let src = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "source snapshot must be string",
                )?;
                let bmark = expect_str(
                    args.get(1).unwrap_or(&ZcpValue::Nil),
                    "bookmark path must be string",
                )?;
                if check_only {
                    self.host.check_bookmark(&src, &bmark)
                } else {
                    self.host.sync_bookmark(&src, &bmark)
                }
            }
            "rollback" => {
                let ds = expect_str(
                    args.first().unwrap_or(&ZcpValue::Nil),
                    "dataset path must be string",
                )?;
                if check_only {
                    self.host.check_rollback(&ds)
                } else {
                    self.host.sync_rollback(&ds)
                }
            }
            _ => return Err(ZcpError::InvalidArg),
        };
        Ok(match res {
            Ok(()) => 0,
            Err(e) => e.to_lua_errno(),
        })
    }
}

#[derive(Clone, Copy)]
enum ZfsListKind {
    Children,
    Snapshots,
    Bookmarks,
    Holds,
}

fn extract_zfs_list_kind(callee: &Expr) -> Option<ZfsListKind> {
    let Expr::Index { table, key } = callee else {
        return None;
    };
    let Expr::Str(kind) = key.as_ref() else {
        return None;
    };
    let Expr::Index {
        table: root,
        key: list_key,
    } = table.as_ref()
    else {
        return None;
    };
    let Expr::Var(zfs) = root.as_ref() else {
        return None;
    };
    let Expr::Str(list) = list_key.as_ref() else {
        return None;
    };
    if zfs != "zfs" || list != "list" {
        return None;
    }
    match kind.as_str() {
        "children" => Some(ZfsListKind::Children),
        "snapshots" => Some(ZfsListKind::Snapshots),
        "bookmarks" => Some(ZfsListKind::Bookmarks),
        "holds" => Some(ZfsListKind::Holds),
        _ => None,
    }
}

fn expect_int(v: &ZcpValue, msg: &'static str) -> Result<i64, ZcpError> {
    match v {
        ZcpValue::Int(i) => Ok(*i),
        _ => Err(ZcpError::TypeError(msg)),
    }
}

fn expect_str(v: &ZcpValue, msg: &'static str) -> Result<String, ZcpError> {
    match v {
        ZcpValue::Str(s) => Ok(s.clone()),
        _ => Err(ZcpError::TypeError(msg)),
    }
}

fn value_to_concat_str(v: &ZcpValue) -> Result<String, ZcpError> {
    match v {
        ZcpValue::Str(s) => Ok(s.clone()),
        ZcpValue::Int(i) => Ok(format!("{i}")),
        _ => Err(ZcpError::TypeError("'..' expects string or integer")),
    }
}

fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return String::from(s);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}

/// Evaluate a ZFS channel program transactionally against `host`.
///
/// - Validates `limits` and parses `source` before beginning a transaction.
/// - Commits iff execution succeeds **and** `!limits.read_only`.
/// - Rolls back all staged host mutations on any error or when `limits.read_only` is `true`.
pub fn eval_program(
    source: &str,
    args: ZcpValue,
    limits: ZcpLimits,
    host: &mut impl ZcpSyncHost,
) -> Result<ZcpOutcome, ZcpError> {
    limits.validate()?;
    let stmts = parse_program(source)?;
    host.begin_tx()?;
    let mut vm = match Vm::new(limits, args, host) {
        Ok(vm) => vm,
        Err(e) => {
            host.rollback_tx();
            return Err(e);
        }
    };
    match vm.eval_block(&stmts, false) {
        Ok(ctrl) => {
            let value = match ctrl {
                Control::Return(v) => v,
                Control::Next | Control::Break => ZcpValue::Nil,
            };
            let usage = vm.usage;
            let logs = core::mem::take(&mut vm.logs);
            drop(vm);
            match decide_tx_disposition(limits.read_only, true) {
                ZcpTxDisposition::Commit => {
                    host.commit_tx()?;
                    Ok(ZcpOutcome {
                        value,
                        usage,
                        logs,
                        committed: true,
                        rolled_back: false,
                    })
                }
                ZcpTxDisposition::Rollback => {
                    host.rollback_tx();
                    Ok(ZcpOutcome {
                        value,
                        usage,
                        logs,
                        committed: false,
                        rolled_back: true,
                    })
                }
            }
        }
        Err(err) => {
            drop(vm);
            host.rollback_tx();
            Err(err)
        }
    }
}

/// Convenience wrapper for `zfs program -n` dry-run mode (`read_only = true`,
/// guaranteed transaction rollback even when execution succeeds).
pub fn eval_program_dry_run(
    source: &str,
    args: ZcpValue,
    mut limits: ZcpLimits,
    host: &mut impl ZcpSyncHost,
) -> Result<ZcpOutcome, ZcpError> {
    limits.read_only = true;
    eval_program(source, args, limits, host)
}
