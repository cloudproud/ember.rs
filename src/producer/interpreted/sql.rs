//! The SQL reactor's input buffer doubles as its command and template output (edge/core/examples/ember_sql.rs).

use std::cell::Cell;
use std::sync::LazyLock;

use wasmi::{Memory, Store, TypedFunc};
use zeroize::Zeroize;

use super::{Host, Runtime, runtime, start};

const LIMIT: usize = 8192;

struct Parser {
    store: Store<Host>,
    memory: Memory,
    buffer: usize,
    normalize: TypedFunc<(i32, i32), i32>,
}

impl Parser {
    fn new() -> Option<Self> {
        static SQL: LazyLock<Option<Runtime>> = LazyLock::new(|| runtime(include_bytes!("../../ember_sql.wasm")));
        let (mut store, instance) = start(SQL.as_ref()?, 8 << 20)?;
        let buffer = instance.get_typed_func::<(), i32>(&store, "buffer").ok()?.call(&mut store, ()).ok()?;
        Some(Self {
            memory: instance.get_memory(&store, "memory")?,
            buffer: buffer as usize,
            normalize: instance.get_typed_func(&store, "normalize").ok()?,
            store,
        })
    }
}

impl Drop for Parser {
    fn drop(&mut self) {
        self.memory.data_mut(&mut self.store).zeroize();
    }
}

/// One bounded guest per exporting thread. Never queue SQL, parse a truncated prefix or reuse a trapped guest.
pub(crate) fn normalize_sql<T>(sql: &str, mysql: bool, read: impl FnOnce(&str, &str) -> T) -> Option<T> {
    if sql.is_empty() || sql.len() > LIMIT {
        return None;
    }
    thread_local! { static PARSER: Cell<Option<Parser>> = const { Cell::new(None) }; }
    PARSER.try_with(|slot| {
        let mut p = slot.take().or_else(Parser::new)?;
        p.memory.write(&mut p.store, p.buffer, sql.as_bytes()).ok()?;
        let n = p.normalize.call(&mut p.store, (sql.len() as i32, i32::from(mysql))).ok()? as usize;
        if n > LIMIT {
            return None;
        }
        // Memory can move during the call. Erase any input left past the end of the output too.
        let bytes = p.memory.data_mut(&mut p.store).get_mut(p.buffer..p.buffer + n.max(sql.len()))?;
        let result = std::str::from_utf8(&bytes[..n]).ok()?.split_once('\0').map(|(op, template)| read(op, template));
        bytes.zeroize();
        slot.set(Some(p));
        result
    }).ok().flatten()
}
