//! Recursive-descent parser for the bounded ZCP Lua 5.2 subset.
//!
//! Enforces [`ZCP_MAX_PARSE_DEPTH`] on every nested expression, block, or table
//! constructor so malformed deeply nested programs fail cleanly with
//! [`ZcpError::ParseError`] instead of overflowing the stack.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{AssignTarget, BinOp, Expr, Stmt, TableEntry, UnOp};
use crate::lexer::{Token, TokenKind, tokenize};
use crate::limits::{ZCP_MAX_PARSE_DEPTH, ZcpError};

/// Parse a ZCP Lua source string into a top-level statement block.
pub fn parse_program(src: &str) -> Result<Vec<Stmt>, ZcpError> {
    let tokens = tokenize(src)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        depth: 0,
    };
    let body = parser.parse_block(&[TokenKind::Eof])?;
    parser.expect_eof()?;
    Ok(body)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn enter(&mut self) -> Result<(), ZcpError> {
        let next = self
            .depth
            .checked_add(1)
            .ok_or_else(|| self.err("nesting overflow"))?;
        if next > ZCP_MAX_PARSE_DEPTH {
            return Err(self.err("maximum nesting depth exceeded"));
        }
        self.depth = next;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn cur(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("lexer always appends Eof"))
    }

    fn peek(&self) -> &TokenKind {
        &self.cur().kind
    }

    fn peek_at(&self, offset: usize) -> &TokenKind {
        self.tokens
            .get(self.pos.saturating_add(offset))
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn line(&self) -> usize {
        self.cur().line
    }

    fn err(&self, msg: &str) -> ZcpError {
        ZcpError::ParseError {
            line: self.line(),
            message: String::from(msg),
        }
    }

    fn advance(&mut self) -> Token {
        let tok = self.cur().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn eat(&mut self, expected: &TokenKind) -> bool {
        if self.peek() == expected {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &TokenKind, msg: &str) -> Result<(), ZcpError> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(self.err(msg))
        }
    }

    fn expect_ident(&mut self, msg: &str) -> Result<String, ZcpError> {
        match self.advance().kind {
            TokenKind::Ident(s) => Ok(s),
            _ => Err(self.err(msg)),
        }
    }

    fn expect_eof(&self) -> Result<(), ZcpError> {
        if *self.peek() == TokenKind::Eof {
            Ok(())
        } else {
            Err(self.err("unexpected trailing token"))
        }
    }

    fn parse_block(&mut self, terminators: &[TokenKind]) -> Result<Vec<Stmt>, ZcpError> {
        self.enter()?;
        let mut stmts = Vec::new();
        loop {
            while self.eat(&TokenKind::Semi) {}
            if terminators.contains(self.peek()) || *self.peek() == TokenKind::Eof {
                break;
            }
            stmts.push(self.parse_stmt()?);
        }
        self.leave();
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, ZcpError> {
        match self.peek() {
            TokenKind::Local => self.parse_local(),
            TokenKind::Function => self.parse_func_decl(false),
            TokenKind::If => self.parse_if(),
            TokenKind::While => self.parse_while(),
            TokenKind::Repeat => self.parse_repeat(),
            TokenKind::For => self.parse_for(),
            TokenKind::Return => self.parse_return(),
            TokenKind::Break => {
                self.advance();
                Ok(Stmt::Break)
            }
            _ => {
                let expr = self.parse_expr()?;
                if self.eat(&TokenKind::Assign) {
                    let target = match expr {
                        Expr::Var(name) => AssignTarget::Var(name),
                        Expr::Index { table, key } => AssignTarget::Index {
                            table: *table,
                            key: *key,
                        },
                        _ => return Err(self.err("invalid assignment target")),
                    };
                    let value = self.parse_expr()?;
                    Ok(Stmt::Assign { target, value })
                } else {
                    Ok(Stmt::Expr(expr))
                }
            }
        }
    }

    fn parse_local(&mut self) -> Result<Stmt, ZcpError> {
        self.advance(); // `local`
        if *self.peek() == TokenKind::Function {
            return self.parse_func_decl(true);
        }
        let name = self.expect_ident("expected local variable name")?;
        let init = if self.eat(&TokenKind::Assign) {
            Some(self.parse_expr()?)
        } else {
            None
        };
        Ok(Stmt::Local { name, init })
    }

    fn parse_func_decl(&mut self, is_local: bool) -> Result<Stmt, ZcpError> {
        self.advance(); // `function`
        let base = self.expect_ident("expected function name")?;
        let mut target_expr = if !is_local && *self.peek() == TokenKind::Dot {
            Some(Expr::Var(base.clone()))
        } else {
            None
        };
        if let Some(mut tbl) = target_expr.take() {
            while self.eat(&TokenKind::Dot) {
                let field = self.expect_ident("expected field name after '.'")?;
                tbl = Expr::Index {
                    table: Box::new(tbl),
                    key: Box::new(Expr::Str(field)),
                };
            }
            let (params, body) = self.parse_func_body()?;
            let Expr::Index { table, key } = tbl else {
                unreachable!();
            };
            return Ok(Stmt::Assign {
                target: AssignTarget::Index {
                    table: *table,
                    key: *key,
                },
                value: Expr::FuncDef { params, body },
            });
        }
        let (params, body) = self.parse_func_body()?;
        Ok(Stmt::FuncDecl {
            is_local,
            name: base,
            params,
            body,
        })
    }

    fn parse_func_body(&mut self) -> Result<(Vec<String>, Vec<Stmt>), ZcpError> {
        self.expect(&TokenKind::LParen, "expected '(' in function definition")?;
        let mut params = Vec::new();
        if *self.peek() != TokenKind::RParen {
            loop {
                params.push(self.expect_ident("expected parameter name")?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen, "expected ')' after parameter list")?;
        let body = self.parse_block(&[TokenKind::End])?;
        self.expect(&TokenKind::End, "expected 'end' to close function")?;
        Ok((params, body))
    }

    fn parse_if(&mut self) -> Result<Stmt, ZcpError> {
        self.advance(); // `if`
        let mut branches = Vec::new();
        let cond = self.parse_expr()?;
        self.expect(&TokenKind::Then, "expected 'then' after if condition")?;
        let body = self.parse_block(&[TokenKind::ElseIf, TokenKind::Else, TokenKind::End])?;
        branches.push((cond, body));

        while self.eat(&TokenKind::ElseIf) {
            let cond = self.parse_expr()?;
            self.expect(&TokenKind::Then, "expected 'then' after elseif condition")?;
            let body = self.parse_block(&[TokenKind::ElseIf, TokenKind::Else, TokenKind::End])?;
            branches.push((cond, body));
        }
        let else_body = if self.eat(&TokenKind::Else) {
            Some(self.parse_block(&[TokenKind::End])?)
        } else {
            None
        };
        self.expect(&TokenKind::End, "expected 'end' to close if statement")?;
        Ok(Stmt::If {
            branches,
            else_body,
        })
    }

    fn parse_while(&mut self) -> Result<Stmt, ZcpError> {
        self.advance(); // `while`
        let cond = self.parse_expr()?;
        self.expect(&TokenKind::Do, "expected 'do' after while condition")?;
        let body = self.parse_block(&[TokenKind::End])?;
        self.expect(&TokenKind::End, "expected 'end' to close while loop")?;
        Ok(Stmt::While { cond, body })
    }

    fn parse_repeat(&mut self) -> Result<Stmt, ZcpError> {
        self.advance(); // `repeat`
        let body = self.parse_block(&[TokenKind::Until])?;
        self.expect(&TokenKind::Until, "expected 'until' to close repeat loop")?;
        let cond = self.parse_expr()?;
        Ok(Stmt::Repeat { body, cond })
    }

    fn parse_for(&mut self) -> Result<Stmt, ZcpError> {
        self.advance(); // `for`
        let first_var = self.expect_ident("expected loop variable name")?;
        if self.eat(&TokenKind::Assign) {
            let start = self.parse_expr()?;
            self.expect(&TokenKind::Comma, "expected ',' in numeric for")?;
            let limit = self.parse_expr()?;
            let step = if self.eat(&TokenKind::Comma) {
                Some(self.parse_expr()?)
            } else {
                None
            };
            self.expect(&TokenKind::Do, "expected 'do' in numeric for")?;
            let body = self.parse_block(&[TokenKind::End])?;
            self.expect(&TokenKind::End, "expected 'end' to close for loop")?;
            Ok(Stmt::ForNum {
                var: first_var,
                start,
                limit,
                step,
                body,
            })
        } else {
            let val_var = if self.eat(&TokenKind::Comma) {
                Some(self.expect_ident("expected second loop variable name")?)
            } else {
                None
            };
            self.expect(&TokenKind::In, "expected 'in' or '=' in for loop")?;
            let iter = self.parse_expr()?;
            self.expect(&TokenKind::Do, "expected 'do' in generic for")?;
            let body = self.parse_block(&[TokenKind::End])?;
            self.expect(&TokenKind::End, "expected 'end' to close for loop")?;
            Ok(Stmt::ForIn {
                key_var: first_var,
                val_var,
                iter,
                body,
            })
        }
    }

    fn parse_return(&mut self) -> Result<Stmt, ZcpError> {
        self.advance(); // `return`
        if matches!(
            self.peek(),
            TokenKind::End
                | TokenKind::Else
                | TokenKind::ElseIf
                | TokenKind::Until
                | TokenKind::Semi
                | TokenKind::Eof
        ) {
            return Ok(Stmt::Return(None));
        }
        let val = self.parse_expr()?;
        Ok(Stmt::Return(Some(val)))
    }

    fn parse_expr(&mut self) -> Result<Expr, ZcpError> {
        self.enter()?;
        let res = self.parse_or();
        self.leave();
        res
    }

    fn parse_or(&mut self) -> Result<Expr, ZcpError> {
        let mut lhs = self.parse_and()?;
        while self.eat(&TokenKind::Or) {
            let rhs = self.parse_and()?;
            lhs = Expr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, ZcpError> {
        let mut lhs = self.parse_cmp()?;
        while self.eat(&TokenKind::And) {
            let rhs = self.parse_cmp()?;
            lhs = Expr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr, ZcpError> {
        let mut lhs = self.parse_concat()?;
        loop {
            let op = match self.peek() {
                TokenKind::Eq => BinOp::Eq,
                TokenKind::Neq => BinOp::Neq,
                TokenKind::Lt => BinOp::Lt,
                TokenKind::Le => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::Ge => BinOp::Ge,
                _ => break,
            };
            self.advance();
            let rhs = self.parse_concat()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_concat(&mut self) -> Result<Expr, ZcpError> {
        let lhs = self.parse_add()?;
        if self.eat(&TokenKind::Concat) {
            let rhs = self.parse_concat()?;
            Ok(Expr::Binary {
                op: BinOp::Concat,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            })
        } else {
            Ok(lhs)
        }
    }

    fn parse_add(&mut self) -> Result<Expr, ZcpError> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            self.advance();
            let rhs = self.parse_mul()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr, ZcpError> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Mod,
                _ => break,
            };
            self.advance();
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, ZcpError> {
        let op = match self.peek() {
            TokenKind::Not => Some(UnOp::Not),
            TokenKind::Minus => Some(UnOp::Neg),
            TokenKind::Hash => Some(UnOp::Len),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            self.enter()?;
            let expr = self.parse_unary()?;
            self.leave();
            Ok(Expr::Unary {
                op,
                expr: Box::new(expr),
            })
        } else {
            self.parse_postfix()
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr, ZcpError> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                TokenKind::Dot => {
                    self.advance();
                    let field = self.expect_ident("expected field name after '.'")?;
                    expr = Expr::Index {
                        table: Box::new(expr),
                        key: Box::new(Expr::Str(field)),
                    };
                }
                TokenKind::LBracket => {
                    self.advance();
                    let key = self.parse_expr()?;
                    self.expect(&TokenKind::RBracket, "expected ']' after index")?;
                    expr = Expr::Index {
                        table: Box::new(expr),
                        key: Box::new(key),
                    };
                }
                TokenKind::LParen => {
                    self.advance();
                    let mut args = Vec::new();
                    if *self.peek() != TokenKind::RParen {
                        loop {
                            args.push(self.parse_expr()?);
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::RParen, "expected ')' after call arguments")?;
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                    };
                }
                TokenKind::Str(_) => {
                    if let TokenKind::Str(s) = self.advance().kind {
                        expr = Expr::Call {
                            callee: Box::new(expr),
                            args: alloc::vec![Expr::Str(s)],
                        };
                    }
                }
                TokenKind::LBrace => {
                    let tbl = self.parse_table()?;
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args: alloc::vec![tbl],
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, ZcpError> {
        match self.peek().clone() {
            TokenKind::Nil => {
                self.advance();
                Ok(Expr::Nil)
            }
            TokenKind::True => {
                self.advance();
                Ok(Expr::Bool(true))
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr::Bool(false))
            }
            TokenKind::Int(v) => {
                self.advance();
                Ok(Expr::Int(v))
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Expr::Str(s))
            }
            TokenKind::Ident(name) => {
                self.advance();
                Ok(Expr::Var(name))
            }
            TokenKind::LParen => {
                self.advance();
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "expected ')'")?;
                Ok(inner)
            }
            TokenKind::LBrace => self.parse_table(),
            TokenKind::Function => {
                self.advance();
                let (params, body) = self.parse_func_body()?;
                Ok(Expr::FuncDef { params, body })
            }
            _ => Err(self.err("unexpected token in expression")),
        }
    }

    fn parse_table(&mut self) -> Result<Expr, ZcpError> {
        self.enter()?;
        self.expect(&TokenKind::LBrace, "expected '{'")?;
        let mut entries = Vec::new();
        while *self.peek() != TokenKind::RBrace {
            if self.eat(&TokenKind::LBracket) {
                let key = self.parse_expr()?;
                self.expect(&TokenKind::RBracket, "expected ']' in table key")?;
                self.expect(&TokenKind::Assign, "expected '=' after table key")?;
                let value = self.parse_expr()?;
                entries.push(TableEntry::Keyed { key, value });
            } else if matches!(self.peek(), TokenKind::Ident(_))
                && *self.peek_at(1) == TokenKind::Assign
            {
                let name = self.expect_ident("expected table field name")?;
                self.advance(); // `=`
                let value = self.parse_expr()?;
                entries.push(TableEntry::Keyed {
                    key: Expr::Str(name),
                    value,
                });
            } else {
                let value = self.parse_expr()?;
                entries.push(TableEntry::Positional(value));
            }
            if !self.eat(&TokenKind::Comma) && !self.eat(&TokenKind::Semi) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "expected '}' to close table")?;
        self.leave();
        Ok(Expr::Table(entries))
    }
}
