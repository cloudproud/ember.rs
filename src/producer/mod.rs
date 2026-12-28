//! Local extraction, redaction and sealing (docs/contract.md, "Capture"): the edge-core WebAssembly module the Go
//! and Node.js SDKs also embed. Each registration owns a new instance and memory; only the validated module is
//! shared. Only Ember's background thread calls a producer, never the request path.

#[cfg(feature = "compiler")]
mod compiled;
mod interpreted;
#[cfg(feature = "opentelemetry")]
pub(crate) use interpreted::sql::normalize_sql;

use crate::Error;

/// The edge-core reactor (`edge/core`, built for wasm32-wasip1); `make core` refreshes it.
static CORE: &[u8] = include_bytes!("../edge_core.wasm");

/// Memory one guest may use: 256 MiB, like the Go SDK.
const MEMORY_LIMIT: usize = 256 << 20;

/// Selects how the client runs the sealing module. Every choice runs the same extraction, redaction and sealing
/// code; a sealing failure drops the batch, and no runtime sends unsealed data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Runtime {
    /// The compiler when the `compiler` feature is enabled (the default), else the interpreter.
    #[default]
    Auto,
    /// wasmtime's Cranelift compiler: about 15 times the interpreter's throughput. Compiles once per process, in
    /// the background, at the first registration. Needs the `compiler` feature.
    Compiler,
    /// The wasmi interpreter, which generates no executable code: for restricted hosts and targets Cranelift does
    /// not support.
    Interpreter,
}

impl Runtime {
    pub(crate) fn resolve(self) -> Result<Runtime, Error> {
        match self {
            #[cfg(feature = "compiler")]
            Runtime::Auto | Runtime::Compiler => Ok(Runtime::Compiler),
            #[cfg(not(feature = "compiler"))]
            Runtime::Auto => Ok(Runtime::Interpreter),
            #[cfg(not(feature = "compiler"))]
            Runtime::Compiler => Err(Error::config("Runtime::Compiler needs the `compiler` feature")),
            Runtime::Interpreter => Ok(Runtime::Interpreter),
        }
    }
}

/// Why sealing a batch failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SealError {
    /// The guest refused the batch.
    Refused,
    /// The guest trapped and may have changed its allocator or producer: drop it.
    Trap,
}

/// Why a registration has no producer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NewError {
    /// The guest refused the sealing parameters or could not start.
    Registration,
    /// The guest did not apply the redaction settings.
    Redaction,
}

/// A registration's producer.
pub(crate) trait Producer: Send {
    /// Applies an encoded `Redaction`, before the first seal. After `false` the producer must not seal.
    fn redact(&mut self, settings: &[u8]) -> bool;

    /// Seals a local `CaptureBatch` into an encoded `SealedBatch`, written to `out`.
    fn seal(&mut self, raw: &[u8], out: &mut dyn std::io::Write) -> Result<(), SealError>;
}

/// A producer for the encoded `InstanceRegistered` that applies `redaction`, an encoded `Redaction`. The caller
/// erases both.
pub(crate) fn new(
    runtime: Runtime,
    registration: &[u8],
    redaction: Option<&[u8]>,
) -> Result<Box<dyn Producer>, NewError> {
    let producer = match runtime {
        #[cfg(feature = "compiler")]
        Runtime::Compiler => compiled::Producer::new(registration).map(|p| Box::new(p) as Box<dyn Producer>),
        _ => interpreted::Producer::new(registration).map(|p| Box::new(p) as Box<dyn Producer>),
    };
    let mut producer = producer.ok_or(NewError::Registration)?;
    if redaction.is_some_and(|settings| !producer.redact(settings)) {
        return Err(NewError::Redaction);
    }
    Ok(producer)
}

/// The six WASI imports edge-core uses, on the guest's memory: real entropy for every envelope and the wall clock
/// for UUIDv7. It has no environment, and its panic messages (`fd_write`) are discarded: they could hold captured
/// data.
mod wasi {
    pub const MODULE: &str = "wasi_snapshot_preview1";
    const SUCCESS: i32 = 0;
    pub const FAULT: i32 = 21;
    const INVAL: i32 = 28;
    const IO: i32 = 29;

    fn range(mem: &mut [u8], at: i32, len: usize) -> Option<&mut [u8]> {
        let at = at as u32 as usize;
        mem.get_mut(at..at.checked_add(len)?)
    }

    fn put(mem: &mut [u8], at: i32, bytes: &[u8]) -> i32 {
        match range(mem, at, bytes.len()) {
            Some(dest) => {
                dest.copy_from_slice(bytes);
                SUCCESS
            }
            None => FAULT,
        }
    }

    pub fn random_get(mem: &mut [u8], buf: i32, len: i32) -> i32 {
        match range(mem, buf, len as u32 as usize).map(getrandom::fill) {
            Some(Ok(())) => SUCCESS,
            Some(Err(_)) => IO,
            None => FAULT,
        }
    }

    pub fn environ_sizes_get(mem: &mut [u8], count: i32, size: i32) -> i32 {
        match put(mem, count, &[0; 4]) {
            SUCCESS => put(mem, size, &[0; 4]),
            e => e,
        }
    }

    pub fn clock_time_get(mem: &mut [u8], id: i32, out: i32) -> i32 {
        // Realtime and monotonic: the guest reads the clock only for UUIDv7 timestamps.
        if !matches!(id, 0 | 1) {
            return INVAL;
        }
        let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        put(mem, out, &ns.to_le_bytes())
    }

    pub fn fd_write(mem: &mut [u8], iovs: i32, n: i32, written: i32) -> i32 {
        let mut total = 0u32;
        for i in 0..n as u32 as usize {
            let Some(len) = range(mem, (iovs as u32 as usize + 8 * i + 4) as i32, 4) else { return FAULT };
            total = total.wrapping_add(u32::from_le_bytes((&*len).try_into().unwrap()));
        }
        put(mem, written, &total.to_le_bytes())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use prost::Message;

    use super::*;
    use crate::pb;

    pub(crate) const NODE: &str = "018e8a56-45dd-78e1-b18b-c3d41584c76b";

    /// The test tenant's sealing key: only tests that open evidence see the private half.
    pub(crate) fn sealing_key() -> &'static rsa::PrivateKey {
        static KEY: std::sync::LazyLock<rsa::PrivateKey> =
            std::sync::LazyLock::new(|| rsa::PrivateKey::new(&mut getrandom::SysRng, 3072).unwrap());
        &KEY
    }

    pub(crate) fn registration(instance: &str) -> pb::InstanceRegistered {
        use rsa::pkcs8::EncodePublicKey as _;
        let pem = sealing_key().to_public_key().to_public_key_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        let mut hash_key = vec![0; 32];
        getrandom::fill(&mut hash_key).unwrap();
        pb::InstanceRegistered {
            id: instance.into(),
            node_id: NODE.into(),
            hash_key,
            sealing_public_key: pem,
            key_version: 3,
        }
    }

    fn batch() -> Vec<u8> {
        let operation = [("method", "GET"), ("route", "/")]
            .map(|(key, value)| pb::KeyValue { key: key.into(), value: value.into() })
            .into();
        let ev = pb::Event { source: "http".into(), operation, id: "private".into(), ..Default::default() };
        pb::CaptureBatch { items: vec![pb::Capture { item: Some(pb::capture::Item::Event(ev)) }] }.encode_to_vec()
    }

    pub(crate) fn runtimes() -> Vec<Runtime> {
        let mut r = vec![Runtime::Interpreter];
        if cfg!(feature = "compiler") {
            r.push(Runtime::Compiler);
        }
        r
    }

    #[test]
    fn seals_with_every_runtime() {
        let reg = registration("018e8a56-45dd-78e1-b18b-c3d41584c76c").encode_to_vec();
        for runtime in runtimes() {
            let mut p = new(runtime, &reg, None).unwrap_or_else(|e| panic!("{runtime:?}: {e:?}"));
            let mut out = Vec::new();
            p.seal(&batch(), &mut out).unwrap();
            let sealed = pb::SealedBatch::decode(out.as_slice()).unwrap();
            assert_eq!(sealed.events.len(), 1, "{runtime:?}");
            assert_eq!(sealed.key_version, 3, "{runtime:?}");
            assert!(!out.windows(7).any(|w| w == b"private"), "{runtime:?}: plaintext in the sealed batch");
            assert_eq!(p.seal(b"\xff\xff", &mut Vec::new()), Err(SealError::Refused), "{runtime:?}");
        }
    }

    #[test]
    fn refuses_bad_registration() {
        let mut reg = registration("018e8a56-45dd-78e1-b18b-c3d41584c76c");
        reg.hash_key.truncate(16);
        for runtime in runtimes() {
            assert_eq!(new(runtime, &reg.encode_to_vec(), None).err(), Some(NewError::Registration), "{runtime:?}");
        }
    }

    /// Each registration gets its own entropy: compare the wrapped data keys of two fresh guests.
    #[test]
    fn registrations_are_isolated() {
        let reg = registration("018e8a56-45dd-78e1-b18b-c3d41584c76c").encode_to_vec();
        for runtime in runtimes() {
            let keys: Vec<Vec<u8>> = (0..2)
                .map(|_| {
                    let mut out = Vec::new();
                    new(runtime, &reg, None).unwrap().seal(&batch(), &mut out).unwrap();
                    let sealed = pb::SealedBatch::decode(out.as_slice()).unwrap();
                    sealing_key().decrypt(rsa::Oaep::<sha2::Sha256>::new(), &sealed.wrapped_key).unwrap()
                })
                .collect();
            assert_ne!(keys[0], keys[1], "{runtime:?}");
        }
    }
}
