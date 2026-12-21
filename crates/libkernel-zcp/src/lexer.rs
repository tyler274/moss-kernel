//! Pure-safe lexer for the bounded ZCP Lua 5.2 subset.

use alloc::string::String;
use alloc::vec::Vec;

use crate::limits::{ZCP_MAX_PROGRAM_BYTES, ZCP_MAX_TOKENS, ZcpError};

/// Token kinds recognized by the ZCP Lua parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// `local`
    Local,
    /// `function`
    Function,
    /// `end`
    End,
    /// `if`
    If,
    /// `then`
    Then,
    /// `elseif`
    ElseIf,
    /// `else`
    Else,
    /// `while`
    While,
    /// `do`
    Do,
    /// `repeat`
    Repeat,
    /// `until`
    Until,
    /// `for`
    For,
    /// `in`
    In,
    /// `return`
    Return,
    /// `break`
    Break,
    /// `and`
    And,
    /// `or`
    Or,
    /// `not`
    Not,
    /// `true`
    True,
    /// `false`
    False,
    /// `nil`
    Nil,
    /// Identifier token.
    Ident(String),
    /// Signed 64-bit integer literal.
    Int(i64),
    /// UTF-8 string literal.
    Str(String),
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// `/`
    Slash,
    /// `%`
    Percent,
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
    /// `#`
    Hash,
    /// `=`
    Assign,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `,`
    Comma,
    /// `;`
    Semi,
    /// `.`
    Dot,
    /// `:`
    Colon,
    /// End of input stream.
    Eof,
}

/// Token paired with its 1-based source line number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Lexical token category and payload.
    pub kind: TokenKind,
    /// 1-based line number in the input source.
    pub line: usize,
}

/// Tokenize a ZCP Lua source string into a bounded token stream.
pub fn tokenize(src: &str) -> Result<Vec<Token>, ZcpError> {
    if src.len() > ZCP_MAX_PROGRAM_BYTES {
        return Err(ZcpError::ProgramTooLarge);
    }
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        // Whitespace
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        // Comments
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            if bytes.get(i) == Some(&b'[') && bytes.get(i + 1) == Some(&b'[') {
                i += 2;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    if bytes[i] == b']' && bytes.get(i + 1) == Some(&b']') {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(ZcpError::LexError {
                        line,
                        message: String::from("unterminated block comment"),
                    });
                }
            } else {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }

        if out.len() >= ZCP_MAX_TOKENS {
            return Err(ZcpError::LexError {
                line,
                message: String::from("program exceeds maximum token count"),
            });
        }

        // Long string [[ ... ]]
        if b == b'[' && bytes.get(i + 1) == Some(&b'[') {
            let start_line = line;
            i += 2;
            let start = i;
            let mut end = None;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b']' && bytes.get(i + 1) == Some(&b']') {
                    end = Some(i);
                    i += 2;
                    break;
                }
                i += 1;
            }
            let Some(end_idx) = end else {
                return Err(ZcpError::LexError {
                    line: start_line,
                    message: String::from("unterminated long string"),
                });
            };
            let text =
                core::str::from_utf8(&bytes[start..end_idx]).map_err(|_| ZcpError::LexError {
                    line: start_line,
                    message: String::from("invalid UTF-8 in long string"),
                })?;
            out.push(Token {
                kind: TokenKind::Str(String::from(text)),
                line: start_line,
            });
            continue;
        }

        // Quoted string '...' or "..."
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start_line = line;
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                if c == b'\n' {
                    return Err(ZcpError::LexError {
                        line: start_line,
                        message: String::from("unterminated string literal"),
                    });
                }
                if c == b'\\' {
                    i += 1;
                    let esc = *bytes.get(i).ok_or_else(|| ZcpError::LexError {
                        line: start_line,
                        message: String::from("unterminated escape sequence"),
                    })?;
                    let ch = match esc {
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        b'\\' => '\\',
                        b'"' => '"',
                        b'\'' => '\'',
                        b'0' => '\0',
                        _ => {
                            return Err(ZcpError::LexError {
                                line: start_line,
                                message: String::from("unsupported string escape"),
                            });
                        }
                    };
                    s.push(ch);
                    i += 1;
                } else {
                    let rest = &src[i..];
                    let ch = rest.chars().next().ok_or_else(|| ZcpError::LexError {
                        line: start_line,
                        message: String::from("invalid UTF-8 in string"),
                    })?;
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(ZcpError::LexError {
                    line: start_line,
                    message: String::from("unterminated string literal"),
                });
            }
            out.push(Token {
                kind: TokenKind::Str(s),
                line: start_line,
            });
            continue;
        }

        // Integer literal (decimal or 0x hex)
        if b.is_ascii_digit() {
            let start = i;
            if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                i += 2;
                let hex_start = i;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i == hex_start {
                    return Err(ZcpError::LexError {
                        line,
                        message: String::from("empty hex literal"),
                    });
                }
                let val = i64::from_str_radix(&src[hex_start..i], 16).map_err(|_| {
                    ZcpError::LexError {
                        line,
                        message: String::from("hex integer overflow"),
                    }
                })?;
                out.push(Token {
                    kind: TokenKind::Int(val),
                    line,
                });
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let val = src[start..i]
                    .parse::<i64>()
                    .map_err(|_| ZcpError::LexError {
                        line,
                        message: String::from("integer literal overflow"),
                    })?;
                out.push(Token {
                    kind: TokenKind::Int(val),
                    line,
                });
            }
            continue;
        }

        // Identifier or keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &src[start..i];
            let kind = match ident {
                "local" => TokenKind::Local,
                "function" => TokenKind::Function,
                "end" => TokenKind::End,
                "if" => TokenKind::If,
                "then" => TokenKind::Then,
                "elseif" => TokenKind::ElseIf,
                "else" => TokenKind::Else,
                "while" => TokenKind::While,
                "do" => TokenKind::Do,
                "repeat" => TokenKind::Repeat,
                "until" => TokenKind::Until,
                "for" => TokenKind::For,
                "in" => TokenKind::In,
                "return" => TokenKind::Return,
                "break" => TokenKind::Break,
                "and" => TokenKind::And,
                "or" => TokenKind::Or,
                "not" => TokenKind::Not,
                "true" => TokenKind::True,
                "false" => TokenKind::False,
                "nil" => TokenKind::Nil,
                _ => TokenKind::Ident(String::from(ident)),
            };
            out.push(Token { kind, line });
            continue;
        }

        // Multi- and single-character operators
        let next = bytes.get(i + 1).copied();
        let (kind, advance) = match (b, next) {
            (b'=', Some(b'=')) => (TokenKind::Eq, 2),
            (b'~', Some(b'=')) => (TokenKind::Neq, 2),
            (b'<', Some(b'=')) => (TokenKind::Le, 2),
            (b'>', Some(b'=')) => (TokenKind::Ge, 2),
            (b'.', Some(b'.')) => (TokenKind::Concat, 2),
            (b'+', _) => (TokenKind::Plus, 1),
            (b'-', _) => (TokenKind::Minus, 1),
            (b'*', _) => (TokenKind::Star, 1),
            (b'/', _) => (TokenKind::Slash, 1),
            (b'%', _) => (TokenKind::Percent, 1),
            (b'<', _) => (TokenKind::Lt, 1),
            (b'>', _) => (TokenKind::Gt, 1),
            (b'#', _) => (TokenKind::Hash, 1),
            (b'=', _) => (TokenKind::Assign, 1),
            (b'(', _) => (TokenKind::LParen, 1),
            (b')', _) => (TokenKind::RParen, 1),
            (b'{', _) => (TokenKind::LBrace, 1),
            (b'}', _) => (TokenKind::RBrace, 1),
            (b'[', _) => (TokenKind::LBracket, 1),
            (b']', _) => (TokenKind::RBracket, 1),
            (b',', _) => (TokenKind::Comma, 1),
            (b';', _) => (TokenKind::Semi, 1),
            (b'.', _) => (TokenKind::Dot, 1),
            (b':', _) => (TokenKind::Colon, 1),
            _ => {
                return Err(ZcpError::LexError {
                    line,
                    message: String::from("unexpected character"),
                });
            }
        };
        i += advance;
        out.push(Token { kind, line });
    }

    out.push(Token {
        kind: TokenKind::Eof,
        line,
    });
    Ok(out)
}
