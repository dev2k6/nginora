//! Source file registry, `miette` graphical diagnostic rendering, and `-T` expanded
//! configuration formatting with automatic secret redaction.

use std::fmt;
use std::path::PathBuf;

use miette::{GraphicalReportHandler, GraphicalTheme, LabeledSpan, NamedSource, SourceCode};
use nginora_ast::{
    ArgKind, ConfigFile, FileId, Lexer, MAX_FORMAT_DEPTH, ParseError, SourceSpan, Statement,
    TokenKind, is_secret_directive, is_secret_kv_key, redact_url_userinfo,
};

use crate::{Diagnostic, DiagnosticCode, Severity};

/// Byte-offset shift entry produced when redacting a secret span inside a loaded `.conf` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RedactionEdit {
    orig_start: usize,
    orig_end: usize,
    replacement_len: usize,
}

/// Metadata and redacted text of a single `.conf` source file loaded during compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSource {
    /// Assigned compact file ID.
    pub id: FileId,
    /// Display name or path shown in diagnostics and `-T` headers.
    pub name: String,
    /// Canonical or resolved filesystem path, if loaded from disk.
    pub path: Option<PathBuf>,
    /// Redacted UTF-8 source text safe for `miette` snippets and `-T` dumps.
    pub content: String,
    /// Sorted non-overlapping byte-offset edits mapping original AST spans to `content`.
    edits: Vec<RedactionEdit>,
}

impl LoadedSource {
    /// Remaps an original AST [`SourceSpan`] `(offset, len)` into `(offset, len)` within the
    /// redacted `self.content` buffer so `miette` carets remain byte-accurate without leaking secrets.
    #[must_use]
    pub fn remap_span(&self, span: SourceSpan) -> (usize, usize) {
        if self.edits.is_empty() {
            let start = span.offset.min(self.content.len());
            let end = span.offset.saturating_add(span.len).min(self.content.len());
            return (start, end.saturating_sub(start));
        }

        let orig_start = span.offset;
        let orig_end = span.offset.saturating_add(span.len);
        let mapped_start = remap_offset_start(orig_start, &self.edits).min(self.content.len());
        let mapped_end = if span.len == 0 {
            mapped_start
        } else {
            remap_offset_end(orig_end, &self.edits).min(self.content.len())
        };
        (mapped_start, mapped_end.saturating_sub(mapped_start))
    }
}

/// Registry of all `.conf` files (root + resolved `include`s) participating in a build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceMap {
    files: Vec<LoadedSource>,
}

impl SourceMap {
    /// Creates an empty [`SourceMap`].
    #[must_use]
    pub fn new() -> Self {
        Self { files: Vec::new() }
    }

    /// Registers a new source file, immediately scrubbing secret arguments via lexical analysis
    /// so even syntax-error diagnostics never expose plaintext credentials.
    pub fn add_file(
        &mut self,
        name: impl Into<String>,
        path: Option<PathBuf>,
        content: impl Into<String>,
    ) -> FileId {
        let id = FileId(self.files.len() as u32);
        let raw = content.into();
        let (redacted, edits) = redact_source_lexical(id, &raw);
        self.files.push(LoadedSource {
            id,
            name: name.into(),
            path,
            content: redacted,
            edits,
        });
        id
    }

    /// Refines a registered file's redacted source text and span-shift table using its parsed AST.
    pub fn apply_ast_redaction(&mut self, id: FileId, raw_src: &str, statements: &[Statement]) {
        if let Some(slot) = self.files.get_mut(id.0 as usize) {
            let (redacted, edits) = redact_source_with_ast(raw_src, statements);
            slot.content = redacted;
            slot.edits = edits;
        }
    }

    /// Looks up a loaded source file by [`FileId`].
    #[must_use]
    pub fn get(&self, id: FileId) -> Option<&LoadedSource> {
        self.files.get(id.0 as usize)
    }

    /// Returns all loaded files in load/expansion order.
    #[must_use]
    pub fn files(&self) -> &[LoadedSource] {
        &self.files
    }

    /// Returns the number of loaded files.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Returns `true` if no files are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Converts an `nginora-ast` [`ParseError`] into a Layer-1 [`Diagnostic`] preserving its exact
/// `NGN-E0001..E0003` code and [`nginora_ast::SourceSpan`].
#[must_use]
pub fn diagnostic_from_parse_error(err: &ParseError) -> Diagnostic {
    match err {
        ParseError::UnterminatedString { span } => Diagnostic::error(
            DiagnosticCode::E0001,
            err.to_string(),
            Some(*span),
            Some("close the string literal with a matching quote".to_owned()),
        ),
        ParseError::MissingSemicolon { span } => Diagnostic::error(
            DiagnosticCode::E0002,
            err.to_string(),
            Some(*span),
            Some("terminate simple directives with ';'".to_owned()),
        ),
        ParseError::UnclosedBlock { span } => Diagnostic::error(
            DiagnosticCode::E0003,
            err.to_string(),
            Some(*span),
            Some("add a matching closing '}'".to_owned()),
        ),
        ParseError::UnexpectedToken { span, .. } => Diagnostic::error(
            DiagnosticCode::E0002,
            err.to_string(),
            Some(*span),
            Some("check directive syntax, quotes, and block delimiters".to_owned()),
        ),
    }
}

impl miette::Diagnostic for Diagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        Some(Box::new(self.code.as_str()))
    }

    fn severity(&self) -> Option<miette::Severity> {
        Some(match self.severity {
            Severity::Error => miette::Severity::Error,
            Severity::Warning => miette::Severity::Warning,
            Severity::Info => miette::Severity::Advice,
        })
    }

    fn help<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        self.help
            .as_deref()
            .map(|h| Box::new(h) as Box<dyn fmt::Display + 'a>)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        let span = self.span?;
        let label = LabeledSpan::at(span.to_miette_span(), self.code.as_str());
        Some(Box::new(std::iter::once(label)))
    }
}

/// Source-attached [`miette::Diagnostic`] wrapper pairing a [`Diagnostic`] with its
/// [`NamedSource`] from [`SourceMap`] for graphical caret rendering.
#[derive(Debug, Clone)]
pub struct MietteDiagnostic {
    diagnostic: Diagnostic,
    remapped_span: Option<(usize, usize)>,
    source: Option<NamedSource<String>>,
}

impl MietteDiagnostic {
    /// Attaches redacted source text from `sources` to `diagnostic` and remaps span offsets.
    #[must_use]
    pub fn from_diagnostic(diagnostic: Diagnostic, sources: &SourceMap) -> Self {
        let mut remapped_span = None;
        let source = diagnostic
            .span
            .and_then(|sp| sources.get(sp.file_id).map(|file| (sp, file)))
            .map(|(sp, file)| {
                remapped_span = Some(file.remap_span(sp));
                NamedSource::new(file.name.clone(), file.content.clone())
            });
        Self {
            diagnostic,
            remapped_span,
            source,
        }
    }

    /// Returns the underlying [`Diagnostic`].
    #[must_use]
    pub const fn inner(&self) -> &Diagnostic {
        &self.diagnostic
    }
}

impl fmt::Display for MietteDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.diagnostic.message)
    }
}

impl std::error::Error for MietteDiagnostic {}

impl miette::Diagnostic for MietteDiagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        Some(Box::new(self.diagnostic.code.as_str()))
    }

    fn severity(&self) -> Option<miette::Severity> {
        self.diagnostic.severity()
    }

    fn help<'a>(&'a self) -> Option<Box<dyn fmt::Display + 'a>> {
        self.diagnostic.help()
    }

    fn source_code(&self) -> Option<&dyn SourceCode> {
        self.source.as_ref().map(|s| s as &dyn SourceCode)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = LabeledSpan> + '_>> {
        let span = self.diagnostic.span?;
        let miette_span: miette::SourceSpan = self
            .remapped_span
            .map_or_else(|| span.to_miette_span(), |(off, len)| (off, len).into());
        let label = LabeledSpan::at(miette_span, self.diagnostic.message.clone());
        Some(Box::new(std::iter::once(label)))
    }
}

/// Renders a list of [`Diagnostic`]s with `miette`'s Unicode graphical report handler
/// (without ANSI escape sequences, suitable for deterministic CLI output and snapshot tests).
#[must_use]
pub fn render_diagnostics(diagnostics: &[Diagnostic], sources: &SourceMap) -> String {
    let handler = GraphicalReportHandler::new_themed(GraphicalTheme::unicode_nocolor());
    let mut out = String::new();
    for diag in diagnostics {
        let miette_diag = MietteDiagnostic::from_diagnostic(diag.clone(), sources);
        if handler.render_report(&mut out, &miette_diag).is_err() {
            let _ = fmt::Write::write_fmt(&mut out, format_args!("{diag}\n"));
        }
    }
    out
}

/// Formats all loaded configuration files in Nginx `-T` convention
/// (`# configuration file <path>:\n...`) with secret directive values redacted to `"[REDACTED]"`.
#[must_use]
pub fn format_expanded_conf_redacted(
    sources: &SourceMap,
    _per_file_asts: &[(FileId, ConfigFile)],
) -> String {
    let mut out = String::new();
    for file in sources.files() {
        let _ = fmt::Write::write_fmt(
            &mut out,
            format_args!("# configuration file {}:\n", file.name),
        );
        out.push_str(&file.content);
        if !file.content.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn remap_offset_start(pos: usize, edits: &[RedactionEdit]) -> usize {
    let mut delta: isize = 0;
    for edit in edits {
        if edit.orig_end <= pos {
            let orig_len = edit.orig_end.saturating_sub(edit.orig_start) as isize;
            delta += (edit.replacement_len as isize) - orig_len;
        } else if edit.orig_start < pos {
            return (edit.orig_start as isize).saturating_add(delta).max(0) as usize;
        } else {
            break;
        }
    }
    (pos as isize).saturating_add(delta).max(0) as usize
}

fn remap_offset_end(end_pos: usize, edits: &[RedactionEdit]) -> usize {
    let mut delta: isize = 0;
    for edit in edits {
        if edit.orig_end <= end_pos {
            let orig_len = edit.orig_end.saturating_sub(edit.orig_start) as isize;
            delta += (edit.replacement_len as isize) - orig_len;
        } else if edit.orig_start < end_pos {
            return (edit.orig_start as isize)
                .saturating_add(delta)
                .saturating_add(edit.replacement_len as isize)
                .max(0) as usize;
        } else {
            break;
        }
    }
    (end_pos as isize).saturating_add(delta).max(0) as usize
}

fn apply_replacements(
    src: &str,
    mut replacements: Vec<(usize, usize, String)>,
) -> (String, Vec<RedactionEdit>) {
    if replacements.is_empty() {
        return (src.to_owned(), Vec::new());
    }
    replacements.sort_by_key(|&(start, _, _)| start);

    let mut out = String::with_capacity(src.len());
    let mut edits = Vec::with_capacity(replacements.len());
    let mut cursor = 0usize;

    for (start, len, rep) in replacements {
        let end = start.saturating_add(len);
        if len == 0 || start < cursor || end > src.len() {
            continue;
        }
        if let Some((before, _)) = src.split_at_checked(start)
            && let Some((_, slice)) = before.split_at_checked(cursor)
        {
            out.push_str(slice);
        }
        edits.push(RedactionEdit {
            orig_start: start,
            orig_end: end,
            replacement_len: rep.len(),
        });
        out.push_str(&rep);
        cursor = end;
    }

    if let Some((_, tail)) = src.split_at_checked(cursor) {
        out.push_str(tail);
    }
    (out, edits)
}

fn redact_source_with_ast(src: &str, statements: &[Statement]) -> (String, Vec<RedactionEdit>) {
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut stack: Vec<(&[Statement], usize)> = vec![(statements, 0)];

    while let Some((stmts, depth)) = stack.pop() {
        for stmt in stmts {
            let name = stmt.name();
            if name != "rate_limit_backend" && is_secret_directive(name) {
                for arg in &stmt.args {
                    replacements.push((arg.span.offset, arg.span.len, "\"[REDACTED]\"".to_owned()));
                }
            } else {
                for (idx, arg) in stmt.args.iter().enumerate() {
                    if name == "rate_limit_backend" && idx == 0 {
                        replacements.push((
                            arg.span.offset,
                            arg.span.len,
                            "\"[REDACTED]\"".to_owned(),
                        ));
                    } else if let Some((k, _)) = arg.kv_parts()
                        && is_secret_kv_key(k)
                    {
                        replacements.push((
                            arg.span.offset,
                            arg.span.len,
                            format!("{k}=\"[REDACTED]\""),
                        ));
                    } else if let Some(redacted_url) = redact_url_userinfo(&arg.raw) {
                        replacements.push((arg.span.offset, arg.span.len, redacted_url));
                    }
                }
            }

            if let Some(children) = &stmt.block
                && depth < MAX_FORMAT_DEPTH
            {
                stack.push((children.as_slice(), depth.saturating_add(1)));
            }
        }
    }

    apply_replacements(src, replacements)
}

fn redact_source_lexical(file_id: FileId, src: &str) -> (String, Vec<RedactionEdit>) {
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    let mut lexer = Lexer::new(file_id, src);
    let mut head_name: Option<String> = None;
    let mut arg_idx: usize = 0;

    loop {
        match lexer.next_token() {
            Ok(Some(tok)) => match tok.kind {
                TokenKind::Whitespace | TokenKind::Comment => {}
                TokenKind::Semicolon | TokenKind::LBrace | TokenKind::RBrace => {
                    head_name = None;
                    arg_idx = 0;
                }
                TokenKind::Arg { value, kind, .. } => {
                    if head_name.is_none() {
                        head_name = Some(value);
                        arg_idx = 0;
                    } else if let Some(ref dir) = head_name {
                        if (dir != "rate_limit_backend" && is_secret_directive(dir))
                            || (dir == "rate_limit_backend" && arg_idx == 0)
                        {
                            replacements.push((
                                tok.span.offset,
                                tok.span.len,
                                "\"[REDACTED]\"".to_owned(),
                            ));
                        } else {
                            let kv_key = match &kind {
                                ArgKind::KvQuoted { key, .. } => Some(key.as_str()),
                                _ => value.split_once('=').map(|(k, _)| k),
                            };
                            if let Some(k) = kv_key
                                && is_secret_kv_key(k)
                            {
                                replacements.push((
                                    tok.span.offset,
                                    tok.span.len,
                                    format!("{k}=\"[REDACTED]\""),
                                ));
                            } else if let Some(redacted_url) = redact_url_userinfo(&tok.raw) {
                                replacements.push((tok.span.offset, tok.span.len, redacted_url));
                            }
                        }
                        arg_idx = arg_idx.saturating_add(1);
                    }
                }
            },
            Ok(None) => break,
            Err(ParseError::UnterminatedString { span }) => {
                let is_secret_ctx = head_name.as_deref().is_some_and(|dir| {
                    (dir != "rate_limit_backend" && is_secret_directive(dir))
                        || (dir == "rate_limit_backend" && arg_idx == 0)
                });
                let tail = src.get(span.offset..).unwrap_or_default();
                let line_len = tail.find('\n').unwrap_or(tail.len());
                let line_slice = tail.get(..line_len).unwrap_or_default();
                if (is_secret_ctx || redact_url_userinfo(line_slice).is_some()) && line_len > 0 {
                    replacements.push((span.offset, line_len, "\"[REDACTED]".to_owned()));
                }
                break;
            }
            Err(_) => break,
        }
    }

    apply_replacements(src, replacements)
}
