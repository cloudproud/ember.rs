//! The wasmi interpreter.

use std::sync::LazyLock;

use wasmi::{Caller, Engine, Extern, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};
use zeroize::Zeroize;

use super::{CORE, MEMORY_LIMIT, SealError, wasi};

#[cfg(feature = "opentelemetry")]
pub(super) mod sql;

struct Host {
    limits: StoreLimits,
}

/// Each reactor shares its validated module and imports, never a guest's memory.
type Runtime = (Engine, Module, Linker<Host>);

fn runtime(bytes: &[u8]) -> Option<Runtime> {
    let engine = Engine::default();
    let module = Module::new(&engine, bytes).ok()?;
    let linker = linker(&engine).ok()?;
    Some((engine, module, linker))
}

fn start((engine, module, linker): &Runtime, limit: usize) -> Option<(Store<Host>, wasmi::Instance)> {
    let mut store = Store::new(engine, Host { limits: StoreLimitsBuilder::new().memory_size(limit).build() });
    store.limiter(|host| &mut host.limits);
    let instance = linker.instantiate_and_start(&mut store, module).ok()?;
    instance.get_typed_func::<(), ()>(&store, "_initialize").ok()?.call(&mut store, ()).ok()?;
    Some((store, instance))
}

fn with_memory(mut caller: Caller<'_, Host>, f: impl FnOnce(&mut [u8]) -> i32) -> i32 {
    match caller.get_export("memory") {
        Some(Extern::Memory(m)) => f(m.data_mut(&mut caller)),
        _ => wasi::FAULT,
    }
}

fn linker(engine: &Engine) -> Result<Linker<Host>, wasmi::errors::LinkerError> {
    let mut l = Linker::new(engine);
    l.func_wrap(wasi::MODULE, "random_get", |c: Caller<'_, Host>, buf: i32, len: i32| {
        with_memory(c, |m| wasi::random_get(m, buf, len))
    })?;
    l.func_wrap(wasi::MODULE, "environ_sizes_get", |c: Caller<'_, Host>, count: i32, size: i32| {
        with_memory(c, |m| wasi::environ_sizes_get(m, count, size))
    })?;
    l.func_wrap(wasi::MODULE, "environ_get", |_: Caller<'_, Host>, _: i32, _: i32| 0i32)?;
    l.func_wrap(wasi::MODULE, "clock_time_get", |c: Caller<'_, Host>, id: i32, _: i64, out: i32| {
        with_memory(c, |m| wasi::clock_time_get(m, id, out))
    })?;
    l.func_wrap(wasi::MODULE, "fd_write", |c: Caller<'_, Host>, _: i32, iovs: i32, n: i32, written: i32| {
        with_memory(c, |m| wasi::fd_write(m, iovs, n, written))
    })?;
    l.func_wrap(wasi::MODULE, "proc_exit", |_: Caller<'_, Host>, code: i32| -> Result<(), wasmi::Error> {
        Err(wasmi::Error::i32_exit(code))
    })?;
    Ok(l)
}

pub(super) struct Producer {
    store: Store<Host>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    redact: TypedFunc<(i32, i32, i32), i32>,
    seal: TypedFunc<(i32, i32, i32), i64>,
    free: TypedFunc<(i32, i32), ()>,
    handle: i32,
}

impl Producer {
    pub(super) fn new(registration: &[u8]) -> Option<Producer> {
        static RUNTIME: LazyLock<Option<Runtime>> = LazyLock::new(|| runtime(CORE));
        let (mut store, instance) = start(RUNTIME.as_ref()?, MEMORY_LIMIT)?;
        // An older core could seal a raw event without removing its access field.
        let reads = instance.get_typed_func::<(), i32>(&store, "ember_producer_reads_access").ok()?;
        if reads.call(&mut store, ()).ok()? == 0 {
            return None;
        }
        let new = instance.get_typed_func::<(i32, i32), i32>(&store, "ember_service_new").ok()?;
        let mut p = Producer {
            memory: instance.get_memory(&store, "memory")?,
            alloc: instance.get_typed_func(&store, "ember_alloc").ok()?,
            redact: instance.get_typed_func(&store, "ember_service_redact").ok()?,
            seal: instance.get_typed_func(&store, "ember_service_seal").ok()?,
            free: instance.get_typed_func(&store, "ember_bytes_free").ok()?,
            handle: 0,
            store,
        };
        let ptr = p.input(registration)?;
        p.handle = new.call(&mut p.store, (ptr, registration.len() as i32)).ok()?;
        (p.handle != 0).then_some(p)
    }

    /// Copies `raw` into a guest allocation, which the next call consumes, erases and frees.
    fn input(&mut self, raw: &[u8]) -> Option<i32> {
        let ptr = self.alloc.call(&mut self.store, i32::try_from(raw.len()).ok()?).ok()?;
        if ptr == 0 {
            return None;
        }
        self.memory.write(&mut self.store, ptr as u32 as usize, raw).ok()?;
        Some(ptr)
    }
}

impl super::Producer for Producer {
    fn redact(&mut self, settings: &[u8]) -> bool {
        let Some(ptr) = self.input(settings) else { return false };
        self.redact.call(&mut self.store, (self.handle, ptr, settings.len() as i32)).is_ok_and(|applied| applied != 0)
    }

    fn seal(&mut self, raw: &[u8], out: &mut dyn std::io::Write) -> Result<(), SealError> {
        let ptr = self.input(raw).ok_or(SealError::Trap)?;
        let result = self.seal.call(&mut self.store, (self.handle, ptr, raw.len() as i32)).map_err(|_| SealError::Trap)?;
        if result == 0 {
            return Err(SealError::Refused);
        }
        let (at, size) = (result as u32 as usize, (result as u64 >> 32) as usize);
        // Read after the call: guest allocations can grow and relocate memory.
        let sealed = self.memory.data(&self.store).get(at..at + size).ok_or(SealError::Trap)?;
        let written = out.write_all(sealed);
        self.free.call(&mut self.store, (at as i32, size as i32)).map_err(|_| SealError::Trap)?;
        written.map_err(|_| SealError::Refused)
    }
}

impl Drop for Producer {
    /// Erases the whole guest memory: the hash key, allocator slack and the guest's stack.
    fn drop(&mut self) {
        self.memory.data_mut(&mut self.store).zeroize();
    }
}
