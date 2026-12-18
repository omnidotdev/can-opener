//! A small lexer per language family, enough to normalize code for clone detection and to pull
//! string literals out for the text comparison
//!
//! It is not a parser: comments and whitespace are dropped, identifiers, numbers, and strings
//! keep only their class, and everything else is a one-character token. Both sides of a
//! comparison go through the same lexer, so its simplifications cancel out

use std::borrow::Cow;

/// How a file is lexed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// js, ts, rs, go, java, c, cpp, cs, php, swift, kt and friends
    CLike,
    /// Python
    Python,
    /// Shell scripts
    Shell,
    /// Ruby
    Ruby,
    /// Any other source file: lowercase words
    Words,
}

/// Extensions lexed as C-like code
const CLIKE: [&str; 24] = [
    "js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "rs", "go", "java", "c", "h", "cc",
    "cpp", "hpp", "cs", "php", "swift", "kt", "kts", "scala", "dart", "vue",
];

/// Extensions of source files without a lexer of their own
const OTHER_CODE: [&str; 14] = [
    "svelte", "astro", "sql", "lua", "ex", "exs", "hs", "zig", "nim", "ml", "clj", "pl", "r", "jl",
];

/// The lexing family for a file path, or `None` when the file is not source code
#[must_use]
pub fn family_of(path: &str) -> Option<Family> {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let extension = name.rsplit_once('.').map(|(_, ext)| ext);

    match extension {
        Some(ext) if CLIKE.contains(&ext) => Some(Family::CLike),
        Some("py" | "pyw") => Some(Family::Python),
        Some("sh" | "bash" | "zsh") => Some(Family::Shell),
        Some("rb" | "rake") => Some(Family::Ruby),
        Some(ext) if OTHER_CODE.contains(&ext) => Some(Family::Words),
        _ => None,
    }
}

/// What a lexeme is
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A name that is not a keyword
    Ident,
    /// A reserved word
    Keyword,
    /// A number
    Number,
    /// A string literal, delimiters included
    Str,
    /// Any other character
    Punct,
}

/// One token of source
#[derive(Debug, Clone, Copy)]
pub struct Lexeme<'a> {
    /// Class of the token
    pub kind: Kind,
    /// Source text of the token
    pub text: &'a str,
}

const C_KEYWORDS: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "break",
    "continue",
    "return",
    "fn",
    "func",
    "function",
    "class",
    "struct",
    "enum",
    "impl",
    "trait",
    "interface",
    "let",
    "const",
    "var",
    "mut",
    "static",
    "pub",
    "public",
    "private",
    "protected",
    "use",
    "import",
    "from",
    "export",
    "default",
    "async",
    "await",
    "new",
    "throw",
    "try",
    "catch",
    "finally",
    "match",
    "yield",
    "package",
    "namespace",
    "using",
    "extends",
    "implements",
    "void",
    "typeof",
    "in",
    "of",
    "as",
    "where",
    "loop",
    "defer",
    "go",
    "chan",
    "select",
    "mod",
    "type",
    "final",
    "abstract",
    "override",
    "virtual",
    "unsafe",
    "extern",
    "crate",
    "super",
    "self",
    "this",
    "null",
    "nil",
    "true",
    "false",
    "none",
    "elif",
];

const PY_KEYWORDS: &[&str] = &[
    "if", "elif", "else", "for", "while", "break", "continue", "return", "def", "class", "import",
    "from", "as", "with", "try", "except", "finally", "raise", "lambda", "yield", "pass", "global",
    "nonlocal", "assert", "del", "in", "is", "not", "and", "or", "async", "await", "none", "true",
    "false", "self",
];

const SH_KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "function", "in", "return", "export", "local", "set", "exit", "source",
];

const RB_KEYWORDS: &[&str] = &[
    "def",
    "end",
    "class",
    "module",
    "if",
    "elsif",
    "else",
    "unless",
    "while",
    "until",
    "do",
    "begin",
    "rescue",
    "ensure",
    "return",
    "yield",
    "require",
    "include",
    "extend",
    "case",
    "when",
    "then",
    "for",
    "in",
    "break",
    "next",
    "self",
    "nil",
    "true",
    "false",
    "and",
    "or",
    "not",
    "attr_accessor",
    "attr_reader",
];

impl Family {
    const fn keywords(self) -> &'static [&'static str] {
        match self {
            Self::CLike => C_KEYWORDS,
            Self::Python => PY_KEYWORDS,
            Self::Shell => SH_KEYWORDS,
            Self::Ruby => RB_KEYWORDS,
            Self::Words => &[],
        }
    }
}

fn is_ident_start(ch: char) -> bool {
    ch.is_alphabetic() || ch == '_' || ch == '$'
}

fn is_ident_part(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '$'
}

/// Cursor over the source with a few helpers
struct Cursor<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Cursor<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn peek_nth(&self, n: usize) -> Option<char> {
        self.rest().chars().nth(n)
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.peek()?;

        self.at += ch.len_utf8();

        Some(ch)
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn skip_line(&mut self) {
        let rest = self.rest();

        self.at += rest.find('\n').unwrap_or(rest.len());
    }

    fn skip_past(&mut self, end: &str) {
        let rest = self.rest();

        self.at += rest.find(end).map_or(rest.len(), |at| at + end.len());
    }

    /// Consume a quoted string whose opening quote is next; `escapes` makes a backslash skip the
    /// following character, and `multiline` lets it run over newlines
    fn quoted(&mut self, quote: char, escapes: bool, multiline: bool) {
        self.bump();

        while let Some(ch) = self.bump() {
            if ch == '\\' && escapes {
                self.bump();
            } else if ch == quote || (ch == '\n' && !multiline) {
                break;
            }
        }
    }

    /// Whether a quote at the cursor closes on the same line within a short distance
    fn closes_soon(&self, quote: char) -> bool {
        self.rest()
            .chars()
            .skip(1)
            .take(200)
            .take_while(|ch| *ch != '\n')
            .any(|ch| ch == quote)
    }
}

/// Lex `text` as `family` source
///
/// `rust` marks Rust source, where a quote can start a lifetime instead of a character
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn lex(text: &str, family: Family, rust: bool) -> Vec<Lexeme<'_>> {
    if family == Family::Words {
        return words(text);
    }

    let keywords = family.keywords();
    let mut cursor = Cursor { text, at: 0 };
    let mut out = Vec::new();

    while let Some(ch) = cursor.peek() {
        let start = cursor.at;

        if ch.is_whitespace() {
            cursor.bump();

            continue;
        }

        // Comments
        match family {
            Family::CLike if cursor.starts_with("//") => {
                cursor.skip_line();

                continue;
            }
            Family::CLike if cursor.starts_with("/*") => {
                cursor.skip_past("*/");

                continue;
            }
            Family::Python | Family::Ruby | Family::Shell if ch == '#' => {
                // A shell `#` only starts a comment at the start of a word
                let word_start = family != Family::Shell
                    || start == 0
                    || text[..start]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_whitespace);

                if word_start {
                    cursor.skip_line();

                    continue;
                }
            }
            Family::Ruby if cursor.starts_with("=begin") => {
                cursor.skip_past("\n=end");

                continue;
            }
            _ => {}
        }

        if ch == '"' || ch == '`' || (ch == '\'' && string_quote(&cursor, family, rust)) {
            consume_string(&mut cursor, family, ch);
            out.push(Lexeme {
                kind: Kind::Str,
                text: &text[start..cursor.at],
            });

            continue;
        }

        if ch.is_ascii_digit() {
            cursor.bump();

            while let Some(next) = cursor.peek() {
                let fraction =
                    next == '.' && cursor.peek_nth(1).is_some_and(|c| c.is_ascii_digit());

                if next.is_alphanumeric() || next == '_' || fraction {
                    cursor.bump();
                } else {
                    break;
                }
            }

            out.push(Lexeme {
                kind: Kind::Number,
                text: &text[start..cursor.at],
            });

            continue;
        }

        if is_ident_start(ch) {
            cursor.bump();

            while cursor.peek().is_some_and(is_ident_part) {
                cursor.bump();
            }

            let word = &text[start..cursor.at];

            // A string prefix (`r"..."`, `b'...'`, `f"..."`) belongs to the string
            let prefix = word.len() <= 2
                && word
                    .chars()
                    .all(|c| "rbfuc".contains(c.to_ascii_lowercase()))
                && matches!(family, Family::Python | Family::CLike);

            if prefix
                && cursor
                    .peek()
                    .is_some_and(|c| c == '"' || (c == '\'' && !rust))
            {
                let quote = cursor.peek().unwrap_or('"');

                consume_string(&mut cursor, family, quote);
                out.push(Lexeme {
                    kind: Kind::Str,
                    text: &text[start..cursor.at],
                });

                continue;
            }

            if prefix
                && rust
                && (word == "r" || word == "br")
                && matches!(cursor.peek(), Some('#' | '"'))
            {
                raw_string(&mut cursor);
                out.push(Lexeme {
                    kind: Kind::Str,
                    text: &text[start..cursor.at],
                });

                continue;
            }

            let kind = if keywords.contains(&word.to_ascii_lowercase().as_str()) {
                Kind::Keyword
            } else {
                Kind::Ident
            };

            out.push(Lexeme { kind, text: word });

            continue;
        }

        cursor.bump();
        out.push(Lexeme {
            kind: Kind::Punct,
            text: &text[start..cursor.at],
        });
    }

    out
}

/// Whether a single quote at the cursor opens a string or character (and not a lifetime)
fn string_quote(cursor: &Cursor, family: Family, rust: bool) -> bool {
    if family == Family::Shell {
        return true;
    }

    if rust {
        // `'a'` and `'\n'` are characters, `'a` is a lifetime
        return cursor.peek_nth(1) == Some('\\') || cursor.peek_nth(2) == Some('\'');
    }

    cursor.closes_soon('\'')
}

fn consume_string(cursor: &mut Cursor, family: Family, quote: char) {
    if family == Family::Python && (cursor.starts_with("\"\"\"") || cursor.starts_with("'''")) {
        let triple: String = std::iter::repeat_n(quote, 3).collect();

        cursor.at += 3;
        cursor.skip_past(&triple);

        return;
    }

    match (family, quote) {
        // A shell single-quoted string has no escapes
        (Family::Shell, '\'') => cursor.quoted(quote, false, true),
        // Plain strings in C-like and Ruby code may hold newlines in a few languages; a stray
        // quote must not swallow the file, so only shell and backticks cross lines
        (_, '`') | (Family::Shell, _) => cursor.quoted(quote, true, true),
        _ => cursor.quoted(quote, true, false),
    }
}

fn raw_string(cursor: &mut Cursor) {
    let mut hashes = 0;

    while cursor.peek() == Some('#') {
        cursor.bump();
        hashes += 1;
    }

    if cursor.peek() != Some('"') {
        return;
    }

    cursor.bump();

    let end: String = std::iter::once('"')
        .chain(std::iter::repeat_n('#', hashes))
        .collect();

    cursor.skip_past(&end);
}

fn words(text: &str) -> Vec<Lexeme<'_>> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;

    for (at, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), ' ')))
    {
        if ch.is_alphanumeric() || ch == '_' {
            start.get_or_insert(at);
        } else if let Some(from) = start.take() {
            let word = &text[from..at];
            let kind = if word.chars().all(|c| c.is_ascii_digit()) {
                Kind::Number
            } else {
                Kind::Keyword
            };

            out.push(Lexeme { kind, text: word });
        }
    }

    out
}

/// The normalized form of a lexeme: identifiers become `I`, numbers and strings `L`, anything
/// else stays as written (keywords lowercase)
#[must_use]
pub fn normal(lexeme: &Lexeme) -> Cow<'static, str> {
    match lexeme.kind {
        Kind::Ident => Cow::Borrowed("I"),
        Kind::Number | Kind::Str => Cow::Borrowed("L"),
        Kind::Keyword | Kind::Punct => Cow::Owned(lexeme.text.to_ascii_lowercase()),
    }
}

/// Contents of the string literals in `text`, quotes removed, in source order
#[must_use]
pub fn string_literals(text: &str, family: Family, rust: bool) -> Vec<String> {
    lex(text, family, rust)
        .iter()
        .filter(|lexeme| lexeme.kind == Kind::Str)
        .map(|lexeme| {
            lexeme
                .text
                .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .trim_matches(|c| c == '"' || c == '\'' || c == '`' || c == '#')
                .to_owned()
        })
        .filter(|content| !content.trim().is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Family, Kind, family_of, lex, normal, string_literals};

    fn norm(text: &str, family: Family) -> String {
        lex(text, family, false)
            .iter()
            .map(|lexeme| normal(lexeme).into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn families_follow_the_extension() {
        assert_eq!(family_of("src/a.rs"), Some(Family::CLike));
        assert_eq!(family_of("a/b.TSX"), Some(Family::CLike));
        assert_eq!(family_of("tool.py"), Some(Family::Python));
        assert_eq!(family_of("run.sh"), Some(Family::Shell));
        assert_eq!(family_of("app.rb"), Some(Family::Ruby));
        assert_eq!(family_of("q.sql"), Some(Family::Words));
        assert_eq!(family_of("README.md"), None);
        assert_eq!(family_of("Makefile"), None);
    }

    #[test]
    fn comments_and_whitespace_vanish() {
        let a = norm("let x = 1; // note\n/* block */ x", Family::CLike);
        let b = norm("let   y=2;x", Family::CLike);

        assert_eq!(a, b);
    }

    #[test]
    fn identifiers_and_literals_collapse() {
        assert_eq!(
            norm("if (count > 10) return \"big\"", Family::CLike),
            "if ( I > L ) return L"
        );
    }

    #[test]
    fn python_and_shell_comments_are_dropped() {
        assert_eq!(norm("x = 1  # one\n", Family::Python), "I = L");
        assert_eq!(norm("echo hi # c\nfi", Family::Shell), "I I fi");
        assert_eq!(norm("echo a#b", Family::Shell), "I I # I");
    }

    #[test]
    fn rust_lifetimes_are_not_strings() {
        let lexemes = lex("fn f<'a>(x: &'a str) -> char { 'z' }", Family::CLike, true);
        let strings = lexemes.iter().filter(|l| l.kind == Kind::Str).count();

        assert_eq!(strings, 1);
    }

    #[test]
    fn python_triple_quotes_and_prefixes_are_one_string() {
        let found = string_literals(
            "x = f\"hello {a}\"\ny = '''two\nlines'''",
            Family::Python,
            false,
        );

        assert_eq!(found, ["hello {a}", "two\nlines"]);
    }

    #[test]
    fn string_literals_come_out_without_quotes() {
        let found = string_literals(
            "const a = 'one two'; const b = `three`; // \"skip me\"",
            Family::CLike,
            false,
        );

        assert_eq!(found, ["one two", "three"]);
    }

    #[test]
    fn unknown_files_become_word_tokens() {
        assert_eq!(
            norm("SELECT name, 42 FROM t", Family::Words),
            "select name L from t"
        );
    }
}
