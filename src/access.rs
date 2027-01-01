//! Request-local access measurements (docs/contract.md, "Access"). Only the embedded producer interprets records.

use std::sync::{Arc, Mutex, OnceLock, Weak};

use prost::Message;

use crate::{Error, http, pb};

mod sql;
#[cfg(test)]
mod tests;

const MAX_BYTES: usize = 64 << 10;
const MAX_STATEMENTS: usize = 64;
const MAX_READS: usize = 48; // Leave room for changes, which usually come last.
const MAX_ROWS: usize = 12;
const MAX_BOUND: usize = 1024;
const MAX_CLAIMS: usize = 32;
const MAX_TEXT: usize = 64;

/// One database value, borrowed only for the call. Use [`Value::Other`] for values such as dates, amounts,
/// binary data and JSON. Only their presence matters. Text longer than 64 bytes is treated the same way.
/// `Option<T>` converts `None` to SQL NULL.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    /// SQL NULL, distinct from an empty string.
    Null,
    /// A boolean.
    Bool(bool),
    /// A signed integer.
    Integer(i64),
    /// An unsigned integer.
    Unsigned(u64),
    /// UTF-8 text, including an identifier as returned by the database.
    Text(&'a str),
    /// A UUID in network byte order. Compared as its hyphenated lowercase text.
    Uuid([u8; 16]),
    /// A non-null value of any other type.
    Other,
}

impl<'a> From<&'a str> for Value<'a> {
    fn from(value: &'a str) -> Self { Self::Text(value) }
}

impl<'a> From<&'a String> for Value<'a> {
    fn from(value: &'a String) -> Self { Self::Text(value) }
}

impl From<bool> for Value<'_> {
    fn from(value: bool) -> Self { Self::Bool(value) }
}

impl From<[u8; 16]> for Value<'_> {
    fn from(value: [u8; 16]) -> Self { Self::Uuid(value) }
}

macro_rules! integers {
    ($($t:ty),*) => { $(
        impl From<$t> for Value<'_> {
            fn from(value: $t) -> Self { Self::Integer(value.into()) }
        }
    )* };
}
integers!(i8, i16, i32, i64, u8, u16, u32);

impl From<u64> for Value<'_> {
    fn from(value: u64) -> Self { Self::Unsigned(value) }
}

impl<'a, T: Into<Value<'a>>> From<Option<T>> for Value<'a> {
    fn from(value: Option<T>) -> Self { value.map_or(Self::Null, Into::into) }
}

impl Value<'_> {
    fn principal(self) -> Option<String> {
        match self {
            Self::Text(s) if (1..=256).contains(&s.len()) => Some(s.into()),
            Self::Integer(n) => Some(n.to_string()),
            Self::Unsigned(n) => Some(n.to_string()),
            Self::Uuid(u) => Some(crate::key::format_uuid(&u)),
            _ => None,
        }
    }

    fn cell(self) -> pb::Cell {
        use pb::cell::Value::{Number, Text, Truth};
        let value = match self {
            Self::Null => None,
            Self::Bool(b) => Some(Truth(b)),
            Self::Integer(n) => Some(Number(n)),
            Self::Unsigned(n) => Some(i64::try_from(n).map_or_else(|_| Text(n.to_string()), Number)),
            Self::Text(s) if s.len() <= MAX_TEXT => Some(Text(s.into())),
            Self::Uuid(u) => Some(Text(crate::key::format_uuid(&u))),
            Self::Text(_) | Self::Other => Some(Text("…".into())),
        };
        pb::Cell { value }
    }
}

/// An SQL statement that succeeded and what it returned or changed. Borrow the driver's values as they are;
/// [`record_statement`] copies only what it keeps. Report a successful lookup even if it found nothing.
///
/// ```
/// use ember::{Statement, record_statement};
/// record_statement(Statement {
///     text: "SELECT company_id FROM memberships WHERE user_id = $1",
///     bound: &[7.into()],
///     columns: &["company_id"],
///     rows: &[&[42.into()]],
///     ..Default::default()
/// });
/// ```
#[derive(Default)]
pub struct Statement<'a> {
    /// SQL as sent, with its placeholders. Never put actual values in column or table names.
    pub text: &'a str,
    /// MySQL or MariaDB syntax. The default is standard SQL (PostgreSQL, SQLite).
    pub mysql: bool,
    /// Bindings in placeholder order, including for `?` and `$1`.
    pub bound: &'a [Value<'a>],
    /// Empty for positional bindings. Otherwise one per binding: `name` for `:name`, `""` for a positional binding.
    pub names: &'a [&'a str],
    /// Total rows returned or affected, at least the length of `rows`. Zero for a write that changed nothing.
    pub count: u64,
    /// Every returned column in order, even when two have the same name.
    pub columns: &'a [&'a str],
    /// Returned rows in column order. Only the first 12 count. Omit rows if your driver merged duplicate names.
    pub rows: &'a [&'a [Value<'a>]],
    /// Set when you couldn't report part of the result, for example after merging duplicate names.
    pub partial: bool,
}

/// Records the authenticated person's database row for the current request. Pass its `id` and whichever columns
/// the service loaded, including roles and foreign keys. The last call wins; `&[]` or a row without an integer,
/// UUID or nonempty text id (at most 256 bytes) forgets the person. The id supplies the request's principal unless
/// [`crate::set_principal`] supplies a nonempty one. No effect outside a request or with access switched off.
///
/// ```
/// ember::set_person(&[("id", 7.into()), ("role", "assistant".into()), ("company_id", 42.into())]);
/// ```
pub fn set_person(row: &[(&str, Value<'_>)]) {
    if let Some(a) = access() {
        a.set_person(row);
    }
}

/// Records a successful statement in the current request, even before [`set_person`]. Statements without a
/// signed-in person or a matched route are discarded. No effect outside a request or with access switched off.
pub fn record_statement(statement: Statement<'_>) {
    if let Some(a) = access() {
        a.record_statement(statement);
    }
}

/// Records a permission check and its result. Use static names, never values: `name` and the table `kind` are
/// readable. Pass `""` for no table. A claim never clears a request or grants access. The first 32 distinct
/// claims count. No effect outside a request or with access switched off.
pub fn claim(name: &str, allowed: bool, kind: &str) {
    if let Some(a) = access() {
        a.claim(name, allowed, kind);
    }
}

/// A reference to this request's access capture, for work in another task. The task-local functions don't follow
/// `tokio::spawn`. Returns `None` outside the middleware or when disabled. Join the work before responding.
pub fn access() -> Option<Access> {
    http::current_access()
}

/// A weak reference to one request, from [`access()`] or [`crate::Exchange::access`]. It doesn't keep the request
/// or its data alive. Calls after the response is complete do nothing.
#[derive(Clone)]
pub struct Access(Weak<Mutex<Option<Capture>>>);

impl Access {
    fn record(&self, f: impl FnOnce(&mut Capture)) {
        if let Some(state) = self.0.upgrade()
            && let Some(capture) = state.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
        {
            f(capture);
        }
    }

    /// Like [`set_person`], for this request.
    pub fn set_person(&self, row: &[(&str, Value<'_>)]) {
        self.record(|c| c.person(row));
    }

    /// Like [`record_statement`], for this request.
    pub fn record_statement(&self, statement: Statement<'_>) {
        self.record(|c| c.statement(statement));
    }

    /// Like [`claim`], for this request.
    pub fn claim(&self, name: &str, allowed: bool, kind: &str) {
        self.record(|c| c.claim(name, allowed, kind));
    }
}

pub(crate) fn enabled(setting: &str) -> Result<bool, Error> {
    match setting.trim().to_ascii_lowercase().as_str() {
        "" | "true" | "1" | "on" | "yes" => Ok(true),
        "false" | "0" | "off" | "no" => Ok(false),
        _ => Err(Error::config("EMBER_ACCESS must be a boolean")),
    }
}

/// No allocation or lock for requests that never use the API. Only the exchange owns the measurements.
pub(crate) struct Scope {
    tables: Option<Arc<[String]>>,
    state: OnceLock<Arc<Mutex<Option<Capture>>>>,
}

impl Scope {
    pub fn new(tables: Option<Arc<[String]>>) -> Self {
        Self { tables, state: OnceLock::new() }
    }

    pub fn access(&self) -> Option<Access> {
        let tables = self.tables.as_ref()?;
        let state = self.state.get_or_init(|| Arc::new(Mutex::new(Some(Capture::new(tables.clone())))));
        Some(Access(Arc::downgrade(state)))
    }

    pub fn finish(&self, matched: bool) -> (Option<String>, Option<pb::Access>) {
        let Some(state) = self.state.get() else { return (None, None) };
        let Some(mut c) = state.lock().unwrap_or_else(|e| e.into_inner()).take() else { return (None, None) };
        let id = c.id.take();
        let access = (matched && id.is_some()).then(|| c.finish());
        (id, access)
    }
}

struct Capture {
    ignored: Arc<[String]>,
    id: Option<String>,
    access: pb::Access,
    statements: Vec<Recorded>,
    reads: usize,
    bytes: [usize; 2],
}

struct Recorded {
    statement: pb::Statement,
    write: bool,
    size: usize,
}

fn named(s: &str) -> bool {
    (1..=128).contains(&s.len()) && !s.contains(char::is_control)
}

impl Capture {
    fn new(ignored: Arc<[String]>) -> Self {
        Self { ignored, id: None, access: pb::Access::default(), statements: Vec::new(), reads: 0, bytes: [0; 2] }
    }

    fn person(&mut self, row: &[(&str, Value<'_>)]) {
        self.id = None;
        self.access.who = None;
        let Some(&(name, value)) = row.iter().find(|(k, _)| k.eq_ignore_ascii_case("id")) else { return };
        let Some(id) = value.principal() else { return };
        self.id = Some(id);
        let mut who = pb::Rows::default();
        // Keep the database id within the producer's first 32 traits, then nonempty columns ahead of empty ones.
        if !matches!(value, Value::Text(s) if s.len() > MAX_TEXT) {
            who.columns.push(name.into());
            who.cells.push(value.cell());
        }
        // Only the producer can tell which traits survive redaction and value classification. Bound the raw
        // row by bytes, not by the number of columns the producer ultimately keeps.
        let mut left = MAX_BYTES / 4 - who.encoded_len();
        'columns: for empty in [false, true] {
            for &(name, value) in row {
                if matches!(value, Value::Null | Value::Text("")) != empty || name.eq_ignore_ascii_case("id")
                    || !named(name) || matches!(value, Value::Other) || matches!(value, Value::Text(s) if s.len() > MAX_TEXT)
                {
                    continue;
                }
                let cell = value.cell();
                let size = 1 + prost::length_delimiter_len(name.len()) + name.len()
                    + prost::encoding::message::encoded_len(2, &cell);
                if size > left {
                    self.access.partial = true;
                    break 'columns;
                }
                left -= size;
                who.columns.push(name.into());
                who.cells.push(cell);
            }
        }
        self.access.who = Some(who);
    }

    fn claim(&mut self, name: &str, allowed: bool, kind: &str) {
        let claims = &mut self.access.claims;
        if !named(name) || (!kind.is_empty() && !named(kind))
            || claims.iter().any(|c| c.name == name && c.allowed == allowed && c.kind == kind)
        {
            return;
        }
        if claims.len() == MAX_CLAIMS {
            self.access.partial = true;
        } else {
            claims.push(pb::Claim { name: name.into(), allowed, kind: kind.into() });
        }
    }

    fn statement(&mut self, s: Statement<'_>) {
        if self.statements.len() == MAX_STATEMENTS || s.text.len() > MAX_BYTES {
            self.access.partial = true;
            return;
        }
        let Some(write) = sql::classify(s.text, s.mysql, &self.ignored) else { return };
        let used = &mut self.bytes[usize::from(write)];
        if (!write && self.reads == MAX_READS) || *used + s.text.len() > MAX_BYTES
            || (!s.names.is_empty() && s.names.len() != s.bound.len())
            || s.names.iter().take(MAX_BOUND).any(|s| !s.is_empty() && !named(s))
        {
            self.access.partial = true;
            return;
        }
        self.access.partial |= s.partial || s.bound.len() > MAX_BOUND || s.rows.len() > MAX_ROWS
            || (!write && s.count > s.rows.len() as u64);
        let mut statement = pb::Statement {
            text: s.text.into(),
            mysql: s.mysql,
            count: s.count.max(s.rows.len() as u64),
            ..Default::default()
        };
        let bound = &s.bound[..s.bound.len().min(MAX_BOUND)];
        if s.names.is_empty() {
            statement.bound = bound.iter().map(|v| v.cell()).collect();
        } else {
            // The producer indexes '?' by the number of anonymous placeholders before it. Keep those
            // values first, and every name aligned with its value, regardless of the driver's order.
            statement.bound.reserve(bound.len());
            statement.names.reserve(bound.len());
            for positional in [true, false] {
                for (v, &name) in bound.iter().zip(s.names) {
                    if name.is_empty() == positional {
                        statement.bound.push(v.cell());
                        statement.names.push(name.into());
                    }
                }
            }
        }
        if !s.rows.is_empty() {
            // Never drop or reorder a column within a row: even duplicate labels are meaningful by position.
            if s.columns.is_empty() || s.columns.len() > 256 || !s.columns.iter().all(|c| named(c)) {
                self.access.partial = true;
            } else {
                let mut rows = pb::Rows::default();
                for row in s.rows.iter().take(MAX_ROWS) {
                    if row.len() != s.columns.len() {
                        // A later RETURNING id must not slide into this row's position.
                        self.access.partial = true;
                        break;
                    }
                    rows.cells.extend(row.iter().map(|v| v.cell()));
                }
                if !rows.cells.is_empty() {
                    rows.columns = s.columns.iter().map(|&s| s.into()).collect();
                    statement.rows = Some(rows);
                }
            }
        }
        // Bound each group while collecting. At completion, give writes priority within the shared byte budget.
        let size = prost::encoding::message::encoded_len(2, &statement);
        // Never charge a candidate that cannot fit even by itself beside the person and partial flag.
        if *used + size > MAX_BYTES
            || (size > MAX_BYTES / 2 && size + 2 + self.access.encoded_len() > MAX_BYTES)
        {
            self.access.partial = true;
            return;
        }
        *used += size;
        self.reads += usize::from(!write);
        self.statements.push(Recorded { statement, write, size });
    }

    fn finish(mut self) -> pb::Access {
        // Reserve the two bytes of partial even if we only discover a dropped statement below.
        let mut left = MAX_BYTES - 2 - self.access.encoded_len();
        let mut keep = 0u64;
        for writes in [true, false] {
            for (i, st) in self.statements.iter().enumerate() {
                if st.write == writes {
                    if st.size <= left {
                        left -= st.size;
                        keep |= 1 << i;
                    } else {
                        self.access.partial = true;
                    }
                }
            }
        }
        self.access.statements = self.statements.into_iter().enumerate()
            .filter_map(|(i, st)| (keep & (1 << i) != 0).then_some(st.statement)).collect();
        self.access
    }
}
