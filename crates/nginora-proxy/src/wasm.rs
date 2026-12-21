//! Sandboxed WebAssembly 1.0 MVP (`wasm_filter`) parser, deterministic stack-machine
//! interpreter, and core `proxy-wasm` HTTP filter ABI runtime.
//!
//! Security & reliability invariants:
//! - `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!()`/unchecked indexing.
//! - Deterministic **instruction fuel limit** (default `100_000` instructions per hook call).
//! - **Capped linear memory** (max `16` pages = `1 MiB`), with every load/store bounds-checked
//!   via `.get()` / `.get_mut()`.
//! - Bounded call depth (`128`) and value stack (`4096`), preventing unbounded recursion or stack
//!   exhaustion.
//! - Pre-compiled immutable [`WasmFilterPlugin`] stored in `RuntimeSnapshot` (loaded via
//!   `spawn_blocking`), executing per-request cleanly in memory without blocking Tokio workers.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use nginora_config::WasmFilterConfig;
use thiserror::Error;

/// Default maximum WebAssembly instructions executed per `proxy-wasm` hook invocation.
pub const DEFAULT_WASM_FUEL_LIMIT: u64 = 100_000;

/// Maximum linear memory pages permitted (`16 * 64 KiB = 1 MiB`).
pub const MAX_WASM_MEMORY_PAGES: u32 = 16;

/// Size of a single WebAssembly linear memory page in bytes.
pub const WASM_PAGE_SIZE: usize = 65_536;

/// Maximum `.wasm` module binary size accepted (`8 MiB`).
pub const MAX_WASM_MODULE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum call frame nesting depth.
pub const MAX_WASM_CALL_DEPTH: usize = 128;

/// Maximum operand stack depth.
pub const MAX_WASM_VALUE_STACK: usize = 4_096;

/// `proxy-wasm` filter return status: continue request/response processing.
pub const PROXY_WASM_ACTION_CONTINUE: i32 = 0;

/// `proxy-wasm` filter return status: pause processing (e.g., after sending local response).
pub const PROXY_WASM_ACTION_PAUSE: i32 = 1;

const WASM_MAGIC: [u8; 4] = [0x00, 0x61, 0x73, 0x6d];
const WASM_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];

const PROXY_STATUS_OK: i32 = 0;
const PROXY_STATUS_NOT_FOUND: i32 = 1;
const PROXY_STATUS_BAD_ARGUMENT: i32 = 2;
const PROXY_STATUS_INTERNAL_FAILURE: i32 = 10;

const HEADER_MAP_REQUEST_HEADERS: i32 = 0;
const HEADER_MAP_RESPONSE_HEADERS: i32 = 2;

const BUFFER_PLUGIN_CONFIG: i32 = 6;
const BUFFER_VM_CONFIG: i32 = 7;

/// Errors emitted when loading or executing a `wasm_filter` module.
#[derive(Debug, Error)]
pub enum WasmError {
    /// Failed to read `.wasm` module file from disk.
    #[error("failed to read wasm module '{path}': {message}")]
    Io {
        /// File path.
        path: String,
        /// OS error description.
        message: String,
    },
    /// Invalid or unsupported WebAssembly 1.0 MVP binary encoding.
    #[error("invalid wasm module: {0}")]
    InvalidModule(String),
    /// Guest exceeded its deterministic instruction fuel budget.
    #[error("wasm execution exhausted fuel limit of {limit} instructions")]
    OutOfFuel {
        /// Configured instruction budget.
        limit: u64,
    },
    /// Guest attempted an out-of-bounds linear memory read or write.
    #[error("wasm memory access out of bounds (offset={offset}, len={len}, mem_len={mem_len})")]
    MemoryOutOfBounds {
        /// Effective byte address.
        offset: usize,
        /// Access byte width.
        len: usize,
        /// Current linear memory length in bytes.
        mem_len: usize,
    },
    /// Deterministic runtime trap (unreachable, divide by zero, stack overflow, bad ABI call).
    #[error("wasm runtime trap: {0}")]
    Trap(String),
    /// Background task join failure.
    #[error("wasm loader background task failed: {0}")]
    Join(String),
}

/// Log severity emitted by `proxy_log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmLogLevel {
    /// Trace severity (`0`).
    Trace,
    /// Debug severity (`1`).
    Debug,
    /// Info severity (`2`).
    Info,
    /// Warn severity (`3`).
    Warn,
    /// Error severity (`4`).
    Error,
    /// Critical severity (`5`).
    Critical,
}

impl WasmLogLevel {
    const fn from_i32(raw: i32) -> Self {
        match raw {
            0 => Self::Trace,
            1 => Self::Debug,
            2 => Self::Info,
            3 => Self::Warn,
            4 => Self::Error,
            _ => Self::Critical,
        }
    }
}

/// Local HTTP response short-circuit emitted by `proxy_send_local_response`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmLocalResponse {
    /// HTTP status code (`100..=599`).
    pub status_code: u16,
    /// Optional status reason phrase.
    pub status_detail: Option<String>,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// Additional response headers.
    pub headers: Vec<(String, String)>,
    /// Optional gRPC status code (`-1` if unused).
    pub grpc_status: Option<i32>,
}

/// Decision returned by a `wasm_filter` execution hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmFilterOutcome {
    /// Continue HTTP processing.
    Continue,
    /// Pause HTTP processing.
    Pause,
    /// Short-circuit the request/response with an immediate local response.
    LocalResponse(WasmLocalResponse),
}

/// Outcome and telemetry from running a single `wasm_filter` hook invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmFilterExecution {
    /// Final hook decision.
    pub outcome: WasmFilterOutcome,
    /// Exact number of Wasm instructions executed.
    pub fuel_consumed: u64,
    /// Log lines emitted by `proxy_log` during execution.
    pub logs: Vec<(WasmLogLevel, String)>,
}

/// Compiled, immutable WebAssembly 1.0 MVP `wasm_filter` module ready for lock-free snapshot
/// sharing across Tokio worker threads.
#[derive(Debug, Clone)]
pub struct WasmFilterPlugin {
    module: Arc<WasmModule>,
    config_json: Arc<str>,
    fuel_limit: u64,
}

/// Maximum host headers permitted per proxy-wasm hook invocation (`NGN-AUDIT-037`).
const MAX_WASM_HOST_HEADERS: usize = 128;

/// Maximum cumulative header key+value bytes permitted per proxy-wasm hook (`NGN-AUDIT-037`).
const MAX_WASM_HOST_HEADER_BYTES: usize = 65_536;

/// Maximum `proxy_log` calls emitted/recorded per proxy-wasm hook invocation (`NGN-AUDIT-037`).
const MAX_WASM_HOOK_LOGS: usize = 64;

impl WasmFilterPlugin {
    /// Parse and validate a `.wasm` binary module into an immutable [`WasmFilterPlugin`].
    pub fn from_bytes(wasm_bytes: &[u8], config_json: Option<String>) -> Result<Self, WasmError> {
        let module = WasmModule::compile(wasm_bytes)?;
        Ok(Self {
            module: Arc::new(module),
            config_json: Arc::from(config_json.unwrap_or_default()),
            fuel_limit: DEFAULT_WASM_FUEL_LIMIT,
        })
    }

    /// Synchronously read and compile a `.wasm` file (intended for `SnapshotCompiler`'s
    /// `spawn_blocking` context).
    pub fn from_file_blocking(
        path: impl AsRef<Path>,
        config_json: Option<String>,
    ) -> Result<Self, WasmError> {
        let path_ref = path.as_ref();
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
        }
        let file = options.open(path_ref).map_err(|err| WasmError::Io {
            path: path_ref.display().to_string(),
            message: err.to_string(),
        })?;
        let metadata = file.metadata().map_err(|err| WasmError::Io {
            path: path_ref.display().to_string(),
            message: err.to_string(),
        })?;
        if !metadata.is_file() {
            return Err(WasmError::Io {
                path: path_ref.display().to_string(),
                message: "WebAssembly module path is not a regular file".to_owned(),
            });
        }
        if metadata.len() > MAX_WASM_MODULE_BYTES as u64 {
            return Err(WasmError::InvalidModule(format!(
                "module exceeds maximum size of {MAX_WASM_MODULE_BYTES} bytes"
            )));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
        file.take((MAX_WASM_MODULE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| WasmError::Io {
                path: path_ref.display().to_string(),
                message: err.to_string(),
            })?;
        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(WasmError::InvalidModule(format!(
                "module exceeds maximum size of {MAX_WASM_MODULE_BYTES} bytes"
            )));
        }
        Self::from_bytes(&bytes, config_json)
    }

    /// Asynchronously read and compile a `.wasm` file offloaded via `tokio::task::spawn_blocking`.
    pub async fn from_file(
        path: impl AsRef<Path>,
        config_json: Option<String>,
    ) -> Result<Self, WasmError> {
        let path_buf = path.as_ref().to_path_buf();
        tokio::task::spawn_blocking(move || Self::from_file_blocking(path_buf, config_json))
            .await
            .map_err(|err| WasmError::Join(err.to_string()))?
    }

    /// Compile from [`WasmFilterConfig`] synchronously (intended for `SnapshotCompiler`).
    pub fn from_config_blocking(cfg: &WasmFilterConfig) -> Result<Self, WasmError> {
        Self::from_file_blocking(&cfg.path, cfg.config.clone())
    }

    /// Override the deterministic instruction fuel limit per hook invocation.
    pub const fn with_fuel_limit(mut self, fuel_limit: u64) -> Self {
        self.fuel_limit = fuel_limit;
        self
    }

    /// Configured instruction fuel limit per hook call.
    pub const fn fuel_limit(&self) -> u64 {
        self.fuel_limit
    }

    /// Execute `proxy_on_http_request_headers` against mutable request headers.
    pub fn run_request_headers(
        &self,
        headers: &mut Vec<(String, String)>,
    ) -> Result<WasmFilterExecution, WasmError> {
        self.run_header_hook(HeaderPhase::Request, headers)
    }

    /// Execute `proxy_on_http_response_headers` against mutable response headers.
    pub fn run_response_headers(
        &self,
        headers: &mut Vec<(String, String)>,
    ) -> Result<WasmFilterExecution, WasmError> {
        self.run_header_hook(HeaderPhase::Response, headers)
    }

    /// Asynchronously executes `proxy_on_http_request_headers` inside `tokio::task::spawn_blocking`
    /// so guest execution never blocks Pingora Tokio worker threads (`NGN-AUDIT-067`).
    pub async fn run_request_headers_async(
        &self,
        headers: &mut Vec<(String, String)>,
    ) -> Result<WasmFilterExecution, WasmError> {
        self.run_header_hook_async(HeaderPhase::Request, headers)
            .await
    }

    /// Asynchronously executes `proxy_on_http_response_headers` inside `tokio::task::spawn_blocking`
    /// so guest execution never blocks Pingora Tokio worker threads (`NGN-AUDIT-067`).
    pub async fn run_response_headers_async(
        &self,
        headers: &mut Vec<(String, String)>,
    ) -> Result<WasmFilterExecution, WasmError> {
        self.run_header_hook_async(HeaderPhase::Response, headers)
            .await
    }

    async fn run_header_hook_async(
        &self,
        phase: HeaderPhase,
        headers: &mut Vec<(String, String)>,
    ) -> Result<WasmFilterExecution, WasmError> {
        let plugin = self.clone();
        let mut owned_headers = std::mem::take(headers);
        let (updated_headers, exec_res) = tokio::task::spawn_blocking(move || {
            let res = plugin.run_header_hook(phase, &mut owned_headers);
            (owned_headers, res)
        })
        .await
        .map_err(|err| WasmError::Join(err.to_string()))?;
        *headers = updated_headers;
        exec_res
    }

    fn run_header_hook(
        &self,
        phase: HeaderPhase,
        headers: &mut Vec<(String, String)>,
    ) -> Result<WasmFilterExecution, WasmError> {
        let mut instance = WasmInstance::instantiate(&self.module, self.fuel_limit)?;

        {
            let mut host = HostContext::new(phase, headers, &self.config_json);
            // Run module start / proxy-wasm lifecycle setup if exported.
            if let Some(start_fn) = self.module.start_func {
                instance.call_func_idx(start_fn, &[], &mut host)?;
            }
            if instance.has_export("proxy_on_vm_start") {
                let cfg_len = i32::try_from(self.config_json.len()).unwrap_or(i32::MAX);
                let _ = instance.call_export(
                    "proxy_on_vm_start",
                    &[Value::I32(0), Value::I32(cfg_len)],
                    &mut host,
                )?;
            }
            if instance.has_export("proxy_on_configure") {
                let cfg_len = i32::try_from(self.config_json.len()).unwrap_or(i32::MAX);
                let _ = instance.call_export(
                    "proxy_on_configure",
                    &[Value::I32(0), Value::I32(cfg_len)],
                    &mut host,
                )?;
            }
            if instance.has_export("proxy_on_context_create") {
                let _ = instance.call_export(
                    "proxy_on_context_create",
                    &[Value::I32(1), Value::I32(0)],
                    &mut host,
                )?;
            }

            let hook_name = match phase {
                HeaderPhase::Request => "proxy_on_http_request_headers",
                HeaderPhase::Response => "proxy_on_http_response_headers",
            };
            let action = if instance.has_export(hook_name) {
                let num_headers = i32::try_from(host.headers.len()).unwrap_or(i32::MAX);
                let results = instance.call_export(
                    hook_name,
                    &[Value::I32(1), Value::I32(num_headers), Value::I32(1)],
                    &mut host,
                )?;
                match results.first() {
                    Some(Value::I32(v)) => *v,
                    _ => PROXY_WASM_ACTION_CONTINUE,
                }
            } else {
                PROXY_WASM_ACTION_CONTINUE
            };

            let fuel_consumed = self.fuel_limit.saturating_sub(instance.fuel_remaining);
            let outcome = if let Some(local_resp) = host.local_response {
                WasmFilterOutcome::LocalResponse(local_resp)
            } else if action == PROXY_WASM_ACTION_PAUSE {
                WasmFilterOutcome::Pause
            } else {
                WasmFilterOutcome::Continue
            };

            Ok(WasmFilterExecution {
                outcome,
                fuel_consumed,
                logs: host.logs,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderPhase {
    Request,
    Response,
}

struct HostContext<'a> {
    phase: HeaderPhase,
    headers: &'a mut Vec<(String, String)>,
    config_json: &'a str,
    local_response: Option<WasmLocalResponse>,
    logs: Vec<(WasmLogLevel, String)>,
}

impl<'a> HostContext<'a> {
    fn new(
        phase: HeaderPhase,
        headers: &'a mut Vec<(String, String)>,
        config_json: &'a str,
    ) -> Self {
        Self {
            phase,
            headers,
            config_json,
            local_response: None,
            logs: Vec::new(),
        }
    }

    fn matches_phase(&self, map_type: i32) -> bool {
        match self.phase {
            HeaderPhase::Request => map_type == HEADER_MAP_REQUEST_HEADERS,
            HeaderPhase::Response => map_type == HEADER_MAP_RESPONSE_HEADERS,
        }
    }
}

// ============================================================================
// WebAssembly 1.0 MVP AST & Binary Parser
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValType {
    I32,
    I64,
    F32,
    F64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockType {
    Empty,
    Val(ValType),
    TypeIdx(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FuncType {
    params: Vec<ValType>,
    results: Vec<ValType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportTarget {
    Func(u32),
    Table(u32),
    Memory(u32),
    Global(u32),
}

#[derive(Debug, Clone)]
enum ImportKind {
    Func(u32),
    Table,
    Memory,
    Global,
}

#[derive(Debug, Clone)]
struct ImportEntry {
    module: String,
    name: String,
    kind: ImportKind,
}

#[derive(Debug, Clone, Copy)]
enum ConstExpr {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
    GlobalGet(u32),
}

#[derive(Debug, Clone)]
struct GlobalSpec {
    val_type: ValType,
    mutable: bool,
    init: ConstExpr,
}

#[derive(Debug, Clone)]
struct ElementSegment {
    table_idx: u32,
    offset: ConstExpr,
    func_indices: Vec<u32>,
}

#[derive(Debug, Clone)]
struct DataSegment {
    mem_idx: u32,
    offset: ConstExpr,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct FuncBody {
    locals: Vec<(u32, ValType)>,
    instrs: Vec<Instr>,
}

#[derive(Debug, Clone, Copy)]
struct MemArg {
    offset: u32,
}

#[derive(Debug, Clone)]
enum Instr {
    Unreachable,
    Nop,
    Block {
        block_type: BlockType,
        end_pc: usize,
    },
    Loop {
        block_type: BlockType,
        end_pc: usize,
    },
    If {
        block_type: BlockType,
        else_pc: usize,
        end_pc: usize,
    },
    Else {
        end_pc: usize,
    },
    End,
    Br(u32),
    BrIf(u32),
    BrTable {
        targets: Vec<u32>,
        default: u32,
    },
    Return,
    Call(u32),
    CallIndirect {
        type_idx: u32,
        table_idx: u32,
    },
    Drop,
    Select,
    LocalGet(u32),
    LocalSet(u32),
    LocalTee(u32),
    GlobalGet(u32),
    GlobalSet(u32),
    I32Load(MemArg),
    I64Load(MemArg),
    F32Load(MemArg),
    F64Load(MemArg),
    I32Load8S(MemArg),
    I32Load8U(MemArg),
    I32Load16S(MemArg),
    I32Load16U(MemArg),
    I64Load8S(MemArg),
    I64Load8U(MemArg),
    I64Load16S(MemArg),
    I64Load16U(MemArg),
    I64Load32S(MemArg),
    I64Load32U(MemArg),
    I32Store(MemArg),
    I64Store(MemArg),
    F32Store(MemArg),
    F64Store(MemArg),
    I32Store8(MemArg),
    I32Store16(MemArg),
    I64Store8(MemArg),
    I64Store16(MemArg),
    I64Store32(MemArg),
    MemorySize,
    MemoryGrow,
    I32Const(i32),
    I64Const(i64),
    F32Const(u32),
    F64Const(u64),
    I32Eqz,
    I32Eq,
    I32Ne,
    I32LtS,
    I32LtU,
    I32GtS,
    I32GtU,
    I32LeS,
    I32LeU,
    I32GeS,
    I32GeU,
    I64Eqz,
    I64Eq,
    I64Ne,
    I64LtS,
    I64LtU,
    I64GtS,
    I64GtU,
    I64LeS,
    I64LeU,
    I64GeS,
    I64GeU,
    I32Clz,
    I32Ctz,
    I32Popcnt,
    I32Add,
    I32Sub,
    I32Mul,
    I32DivS,
    I32DivU,
    I32RemS,
    I32RemU,
    I32And,
    I32Or,
    I32Xor,
    I32Shl,
    I32ShrS,
    I32ShrU,
    I32Rotl,
    I32Rotr,
    I64Clz,
    I64Ctz,
    I64Popcnt,
    I64Add,
    I64Sub,
    I64Mul,
    I64DivS,
    I64DivU,
    I64RemS,
    I64RemU,
    I64And,
    I64Or,
    I64Xor,
    I64Shl,
    I64ShrS,
    I64ShrU,
    I64Rotl,
    I64Rotr,
    I32WrapI64,
    I64ExtendI32S,
    I64ExtendI32U,
    I32Extend8S,
    I32Extend16S,
    I64Extend8S,
    I64Extend16S,
    I64Extend32S,
    F32Add,
    F32Sub,
    F32Mul,
    F32Div,
    F64Add,
    F64Sub,
    F64Mul,
    F64Div,
}

#[derive(Debug)]
struct WasmModule {
    types: Vec<FuncType>,
    imports: Vec<ImportEntry>,
    imported_func_count: usize,
    func_type_indices: Vec<u32>,
    bodies: Vec<FuncBody>,
    initial_memory_pages: u32,
    max_memory_pages: u32,
    initial_table_len: u32,
    globals: Vec<GlobalSpec>,
    exports: BTreeMap<String, ExportTarget>,
    start_func: Option<u32>,
    elements: Vec<ElementSegment>,
    data: Vec<DataSegment>,
}

impl WasmModule {
    fn compile(bytes: &[u8]) -> Result<Self, WasmError> {
        if bytes.len() > MAX_WASM_MODULE_BYTES {
            return Err(WasmError::InvalidModule(format!(
                "module exceeds maximum size of {MAX_WASM_MODULE_BYTES} bytes"
            )));
        }
        let mut cursor = BinaryCursor::new(bytes);
        let magic = cursor.read_exact::<4>()?;
        if magic != WASM_MAGIC {
            return Err(WasmError::InvalidModule("bad wasm magic header".to_owned()));
        }
        let version = cursor.read_exact::<4>()?;
        if version != WASM_VERSION {
            return Err(WasmError::InvalidModule(
                "unsupported wasm binary version".to_owned(),
            ));
        }

        let mut types = Vec::new();
        let mut imports = Vec::new();
        let mut imported_func_count = 0usize;
        let mut func_type_indices = Vec::new();
        let mut bodies = Vec::new();
        let mut initial_memory_pages = 0u32;
        let mut max_memory_pages = MAX_WASM_MEMORY_PAGES;
        let mut has_memory = false;
        let mut initial_table_len = 0u32;
        let mut globals = Vec::new();
        let mut exports = BTreeMap::new();
        let mut start_func = None;
        let mut elements = Vec::new();
        let mut data = Vec::new();
        let mut last_section_order = 0u8;

        while !cursor.is_eof() {
            let section_id = cursor.read_u8()?;
            let section_len = cursor.read_var_u32()? as usize;
            let section_bytes = cursor.read_slice(section_len)?;
            let mut sec = BinaryCursor::new(section_bytes);

            if section_id != 0 {
                let order = section_order(section_id)?;
                if order <= last_section_order {
                    return Err(WasmError::InvalidModule(format!(
                        "wasm section {section_id} out of order"
                    )));
                }
                last_section_order = order;
            }

            match section_id {
                0 => {
                    // Custom section: skip safely.
                }
                1 => {
                    let count = sec.read_var_u32()? as usize;
                    if count > 10_000 {
                        return Err(WasmError::InvalidModule("too many types".to_owned()));
                    }
                    for _ in 0..count {
                        let tag = sec.read_u8()?;
                        if tag != 0x60 {
                            return Err(WasmError::InvalidModule(
                                "expected func type tag 0x60".to_owned(),
                            ));
                        }
                        let param_cnt = sec.read_var_u32()? as usize;
                        let mut params = Vec::with_capacity(param_cnt.min(256));
                        for _ in 0..param_cnt {
                            params.push(sec.read_valtype()?);
                        }
                        let res_cnt = sec.read_var_u32()? as usize;
                        let mut results = Vec::with_capacity(res_cnt.min(16));
                        for _ in 0..res_cnt {
                            results.push(sec.read_valtype()?);
                        }
                        types.push(FuncType { params, results });
                    }
                    sec.ensure_eof("type section")?;
                }
                2 => {
                    let count = sec.read_var_u32()? as usize;
                    if count > 10_000 {
                        return Err(WasmError::InvalidModule("too many imports".to_owned()));
                    }
                    for _ in 0..count {
                        let module = sec.read_name()?;
                        let name = sec.read_name()?;
                        let kind_tag = sec.read_u8()?;
                        let kind = match kind_tag {
                            0x00 => {
                                let type_idx = sec.read_var_u32()?;
                                imported_func_count += 1;
                                ImportKind::Func(type_idx)
                            }
                            0x01 => {
                                let _elem_type = sec.read_u8()?;
                                let (init, _max) = sec.read_limits()?;
                                if init > 4_096 {
                                    return Err(WasmError::InvalidModule(format!(
                                        "imported table initial length {init} exceeds cap 4096"
                                    )));
                                }
                                initial_table_len = initial_table_len.max(init);
                                ImportKind::Table
                            }
                            0x02 => {
                                let (init, max) = sec.read_limits()?;
                                if init > MAX_WASM_MEMORY_PAGES {
                                    return Err(WasmError::InvalidModule(format!(
                                        "imported memory initial pages {init} exceeds cap {MAX_WASM_MEMORY_PAGES}"
                                    )));
                                }
                                has_memory = true;
                                initial_memory_pages = init;
                                max_memory_pages = max
                                    .map(|m| m.min(MAX_WASM_MEMORY_PAGES))
                                    .unwrap_or(MAX_WASM_MEMORY_PAGES);
                                ImportKind::Memory
                            }
                            0x03 => {
                                let _vt = sec.read_valtype()?;
                                let _mut_flag = sec.read_u8()? != 0;
                                ImportKind::Global
                            }
                            other => {
                                return Err(WasmError::InvalidModule(format!(
                                    "unknown import kind {other:#x}"
                                )));
                            }
                        };
                        imports.push(ImportEntry { module, name, kind });
                    }
                    sec.ensure_eof("import section")?;
                }
                3 => {
                    let count = sec.read_var_u32()? as usize;
                    if count > 50_000 {
                        return Err(WasmError::InvalidModule("too many functions".to_owned()));
                    }
                    for _ in 0..count {
                        func_type_indices.push(sec.read_var_u32()?);
                    }
                    sec.ensure_eof("function section")?;
                }
                4 => {
                    let count = sec.read_var_u32()? as usize;
                    for _ in 0..count {
                        let _elem_type = sec.read_u8()?;
                        let (init, _max) = sec.read_limits()?;
                        if init > 4_096 {
                            return Err(WasmError::InvalidModule(format!(
                                "table initial length {init} exceeds cap 4096"
                            )));
                        }
                        initial_table_len = initial_table_len.max(init);
                    }
                    sec.ensure_eof("table section")?;
                }
                5 => {
                    let count = sec.read_var_u32()? as usize;
                    if count > 1 {
                        return Err(WasmError::InvalidModule(
                            "multiple memories are not supported in wasm MVP".to_owned(),
                        ));
                    }
                    if count == 1 {
                        let (init, max) = sec.read_limits()?;
                        if init > MAX_WASM_MEMORY_PAGES {
                            return Err(WasmError::InvalidModule(format!(
                                "wasm memory initial pages {init} exceeds max {MAX_WASM_MEMORY_PAGES}"
                            )));
                        }
                        has_memory = true;
                        initial_memory_pages = init;
                        max_memory_pages = max
                            .map(|m| m.min(MAX_WASM_MEMORY_PAGES))
                            .unwrap_or(MAX_WASM_MEMORY_PAGES);
                    }
                    sec.ensure_eof("memory section")?;
                }
                6 => {
                    let count = sec.read_var_u32()? as usize;
                    for _ in 0..count {
                        let val_type = sec.read_valtype()?;
                        let mutable = match sec.read_u8()? {
                            0x00 => false,
                            0x01 => true,
                            other => {
                                return Err(WasmError::InvalidModule(format!(
                                    "invalid global mutability byte {other:#x}"
                                )));
                            }
                        };
                        let init = sec.read_const_expr()?;
                        globals.push(GlobalSpec {
                            val_type,
                            mutable,
                            init,
                        });
                    }
                    sec.ensure_eof("global section")?;
                }
                7 => {
                    let count = sec.read_var_u32()? as usize;
                    for _ in 0..count {
                        let name = sec.read_name()?;
                        let kind = sec.read_u8()?;
                        let idx = sec.read_var_u32()?;
                        let target = match kind {
                            0x00 => ExportTarget::Func(idx),
                            0x01 => ExportTarget::Table(idx),
                            0x02 => ExportTarget::Memory(idx),
                            0x03 => ExportTarget::Global(idx),
                            other => {
                                return Err(WasmError::InvalidModule(format!(
                                    "unknown export kind {other:#x}"
                                )));
                            }
                        };
                        exports.insert(name, target);
                    }
                    sec.ensure_eof("export section")?;
                }
                8 => {
                    start_func = Some(sec.read_var_u32()?);
                    sec.ensure_eof("start section")?;
                }
                9 => {
                    let count = sec.read_var_u32()? as usize;
                    for _ in 0..count {
                        let table_idx = sec.read_var_u32()?;
                        let offset = sec.read_const_expr()?;
                        let fn_cnt = sec.read_var_u32()? as usize;
                        let mut func_indices = Vec::with_capacity(fn_cnt.min(4_096));
                        for _ in 0..fn_cnt {
                            func_indices.push(sec.read_var_u32()?);
                        }
                        elements.push(ElementSegment {
                            table_idx,
                            offset,
                            func_indices,
                        });
                    }
                    sec.ensure_eof("element section")?;
                }
                10 => {
                    let count = sec.read_var_u32()? as usize;
                    if count != func_type_indices.len() {
                        return Err(WasmError::InvalidModule(format!(
                            "code section count {count} does not match function section count {}",
                            func_type_indices.len()
                        )));
                    }
                    for _ in 0..count {
                        let body_size = sec.read_var_u32()? as usize;
                        let body_bytes = sec.read_slice(body_size)?;
                        bodies.push(parse_func_body(body_bytes)?);
                    }
                    sec.ensure_eof("code section")?;
                }
                11 => {
                    let count = sec.read_var_u32()? as usize;
                    for _ in 0..count {
                        let mem_idx = sec.read_var_u32()?;
                        let offset = sec.read_const_expr()?;
                        let data_len = sec.read_var_u32()? as usize;
                        let seg_bytes = sec.read_slice(data_len)?.to_vec();
                        data.push(DataSegment {
                            mem_idx,
                            offset,
                            bytes: seg_bytes,
                        });
                    }
                    sec.ensure_eof("data section")?;
                }
                other => {
                    return Err(WasmError::InvalidModule(format!(
                        "unknown wasm section id {other}"
                    )));
                }
            }
        }

        if bodies.len() != func_type_indices.len() {
            return Err(WasmError::InvalidModule(
                "missing code section for declared functions".to_owned(),
            ));
        }

        // Validate all function type references exist.
        for &type_idx in &func_type_indices {
            if types.get(type_idx as usize).is_none() {
                return Err(WasmError::InvalidModule(format!(
                    "function references unknown type index {type_idx}"
                )));
            }
        }
        for imp in &imports {
            if let ImportKind::Func(type_idx) = imp.kind
                && types.get(type_idx as usize).is_none()
            {
                return Err(WasmError::InvalidModule(format!(
                    "import '{}.{}' references unknown type index {type_idx}",
                    imp.module, imp.name
                )));
            }
        }

        if !has_memory {
            initial_memory_pages = 0;
            max_memory_pages = MAX_WASM_MEMORY_PAGES;
        }

        Ok(Self {
            types,
            imports,
            imported_func_count,
            func_type_indices,
            bodies,
            initial_memory_pages,
            max_memory_pages,
            initial_table_len,
            globals,
            exports,
            start_func,
            elements,
            data,
        })
    }

    fn func_type(&self, func_idx: u32) -> Result<&FuncType, WasmError> {
        let idx = func_idx as usize;
        let type_idx = if idx < self.imported_func_count {
            let mut seen_funcs = 0usize;
            let mut found = None;
            for imp in &self.imports {
                if let ImportKind::Func(t_idx) = imp.kind {
                    if seen_funcs == idx {
                        found = Some(t_idx);
                        break;
                    }
                    seen_funcs += 1;
                }
            }
            found.ok_or_else(|| WasmError::Trap("invalid imported function index".to_owned()))?
        } else {
            let local_idx = idx - self.imported_func_count;
            self.func_type_indices
                .get(local_idx)
                .copied()
                .ok_or_else(|| WasmError::Trap(format!("function index {func_idx} out of range")))?
        };
        self.types
            .get(type_idx as usize)
            .ok_or_else(|| WasmError::Trap(format!("type index {type_idx} out of range")))
    }

    fn block_arity(&self, bt: BlockType) -> Result<(usize, usize), WasmError> {
        match bt {
            BlockType::Empty => Ok((0, 0)),
            BlockType::Val(_) => Ok((0, 1)),
            BlockType::TypeIdx(idx) => {
                let ft = self
                    .types
                    .get(idx as usize)
                    .ok_or_else(|| WasmError::Trap("invalid block type index".to_owned()))?;
                Ok((ft.params.len(), ft.results.len()))
            }
        }
    }
}

fn section_order(id: u8) -> Result<u8, WasmError> {
    match id {
        1 => Ok(1),
        2 => Ok(2),
        3 => Ok(3),
        4 => Ok(4),
        5 => Ok(5),
        6 => Ok(6),
        7 => Ok(7),
        8 => Ok(8),
        9 => Ok(9),
        10 => Ok(11),
        11 => Ok(12),
        12 => Ok(10), // DataCount if present
        other => Err(WasmError::InvalidModule(format!(
            "unknown wasm section id {other}"
        ))),
    }
}

struct BinaryCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn ensure_eof(&self, context: &str) -> Result<(), WasmError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(WasmError::InvalidModule(format!(
                "trailing bytes in {context}"
            )))
        }
    }

    fn read_u8(&mut self) -> Result<u8, WasmError> {
        let byte =
            self.data.get(self.pos).copied().ok_or_else(|| {
                WasmError::InvalidModule("unexpected end of wasm binary".to_owned())
            })?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], WasmError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], WasmError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| WasmError::InvalidModule("length overflow".to_owned()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| WasmError::InvalidModule("unexpected end of wasm binary".to_owned()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_var_u32(&mut self) -> Result<u32, WasmError> {
        let mut result = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            result |= u32::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(WasmError::InvalidModule(
            "malformed LEB128 u32 integer".to_owned(),
        ))
    }

    fn read_var_i32(&mut self) -> Result<i32, WasmError> {
        let mut result = 0i32;
        let mut shift = 0u32;
        for idx in 0..5 {
            let byte = self.read_u8()?;
            if shift < 32 {
                result |= i32::from(byte & 0x7f).wrapping_shl(shift);
            }
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 32 && (byte & 0x40) != 0 {
                    result |= !0i32 << shift;
                }
                return Ok(result);
            }
            if idx == 4 {
                return Err(WasmError::InvalidModule(
                    "malformed LEB128 i32 integer".to_owned(),
                ));
            }
        }
        Err(WasmError::InvalidModule(
            "malformed LEB128 i32 integer".to_owned(),
        ))
    }

    fn read_var_i64(&mut self) -> Result<i64, WasmError> {
        let mut result = 0i64;
        let mut shift = 0u32;
        for idx in 0..10 {
            let byte = self.read_u8()?;
            if shift < 64 {
                result |= i64::from(byte & 0x7f).wrapping_shl(shift);
            }
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 64 && (byte & 0x40) != 0 {
                    result |= !0i64 << shift;
                }
                return Ok(result);
            }
            if idx == 9 {
                return Err(WasmError::InvalidModule(
                    "malformed LEB128 i64 integer".to_owned(),
                ));
            }
        }
        Err(WasmError::InvalidModule(
            "malformed LEB128 i64 integer".to_owned(),
        ))
    }

    fn read_name(&mut self) -> Result<String, WasmError> {
        let len = self.read_var_u32()? as usize;
        let raw = self.read_slice(len)?;
        std::str::from_utf8(raw)
            .map(str::to_owned)
            .map_err(|_| WasmError::InvalidModule("non-UTF8 name in wasm module".to_owned()))
    }

    fn read_valtype(&mut self) -> Result<ValType, WasmError> {
        match self.read_u8()? {
            0x7f => Ok(ValType::I32),
            0x7e => Ok(ValType::I64),
            0x7d => Ok(ValType::F32),
            0x7c => Ok(ValType::F64),
            other => Err(WasmError::InvalidModule(format!(
                "invalid value type {other:#x}"
            ))),
        }
    }

    fn read_blocktype(&mut self) -> Result<BlockType, WasmError> {
        let first =
            self.data.get(self.pos).copied().ok_or_else(|| {
                WasmError::InvalidModule("unexpected EOF in blocktype".to_owned())
            })?;
        match first {
            0x40 => {
                self.pos += 1;
                Ok(BlockType::Empty)
            }
            0x7f => {
                self.pos += 1;
                Ok(BlockType::Val(ValType::I32))
            }
            0x7e => {
                self.pos += 1;
                Ok(BlockType::Val(ValType::I64))
            }
            0x7d => {
                self.pos += 1;
                Ok(BlockType::Val(ValType::F32))
            }
            0x7c => {
                self.pos += 1;
                Ok(BlockType::Val(ValType::F64))
            }
            _ => {
                let raw = self.read_var_i32()?;
                let idx = u32::try_from(raw).map_err(|_| {
                    WasmError::InvalidModule("negative block type index".to_owned())
                })?;
                Ok(BlockType::TypeIdx(idx))
            }
        }
    }

    fn read_limits(&mut self) -> Result<(u32, Option<u32>), WasmError> {
        let flags = self.read_u8()?;
        let initial = self.read_var_u32()?;
        let max = match flags {
            0x00 => None,
            0x01 => Some(self.read_var_u32()?),
            other => {
                return Err(WasmError::InvalidModule(format!(
                    "invalid limits flag {other:#x}"
                )));
            }
        };
        Ok((initial, max))
    }

    fn read_memarg(&mut self) -> Result<MemArg, WasmError> {
        let _align = self.read_var_u32()?;
        let offset = self.read_var_u32()?;
        Ok(MemArg { offset })
    }

    fn read_const_expr(&mut self) -> Result<ConstExpr, WasmError> {
        let op = self.read_u8()?;
        let expr = match op {
            0x41 => ConstExpr::I32(self.read_var_i32()?),
            0x42 => ConstExpr::I64(self.read_var_i64()?),
            0x43 => ConstExpr::F32(u32::from_le_bytes(self.read_exact::<4>()?)),
            0x44 => ConstExpr::F64(u64::from_le_bytes(self.read_exact::<8>()?)),
            0x23 => ConstExpr::GlobalGet(self.read_var_u32()?),
            other => {
                return Err(WasmError::InvalidModule(format!(
                    "invalid constant expression opcode {other:#x}"
                )));
            }
        };
        let end = self.read_u8()?;
        if end != 0x0b {
            return Err(WasmError::InvalidModule(
                "constant expression missing 0x0b end".to_owned(),
            ));
        }
        Ok(expr)
    }
}

enum ParseControlKind {
    Function,
    Block {
        start_pc: usize,
    },
    Loop {
        start_pc: usize,
    },
    If {
        start_pc: usize,
        else_pc: Option<usize>,
    },
}

fn parse_func_body(bytes: &[u8]) -> Result<FuncBody, WasmError> {
    let mut cur = BinaryCursor::new(bytes);
    let local_decl_cnt = cur.read_var_u32()? as usize;
    let mut locals = Vec::with_capacity(local_decl_cnt.min(256));
    let mut total_locals = 0u32;
    for _ in 0..local_decl_cnt {
        let count = cur.read_var_u32()?;
        total_locals = total_locals
            .checked_add(count)
            .ok_or_else(|| WasmError::InvalidModule("local count overflow".to_owned()))?;
        if total_locals > 4_096 {
            return Err(WasmError::InvalidModule(
                "too many local variables".to_owned(),
            ));
        }
        let vt = cur.read_valtype()?;
        locals.push((count, vt));
    }

    let mut instrs: Vec<Instr> = Vec::new();
    let mut ctrl_stack: Vec<ParseControlKind> = vec![ParseControlKind::Function];

    while !cur.is_eof() {
        let op = cur.read_u8()?;
        let instr = match op {
            0x00 => Instr::Unreachable,
            0x01 => Instr::Nop,
            0x02 => {
                let block_type = cur.read_blocktype()?;
                let start_pc = instrs.len();
                ctrl_stack.push(ParseControlKind::Block { start_pc });
                Instr::Block {
                    block_type,
                    end_pc: 0,
                }
            }
            0x03 => {
                let block_type = cur.read_blocktype()?;
                let start_pc = instrs.len();
                ctrl_stack.push(ParseControlKind::Loop { start_pc });
                Instr::Loop {
                    block_type,
                    end_pc: 0,
                }
            }
            0x04 => {
                let block_type = cur.read_blocktype()?;
                let start_pc = instrs.len();
                ctrl_stack.push(ParseControlKind::If {
                    start_pc,
                    else_pc: None,
                });
                Instr::If {
                    block_type,
                    else_pc: 0,
                    end_pc: 0,
                }
            }
            0x05 => {
                let else_pc = instrs.len();
                let Some(ParseControlKind::If {
                    start_pc,
                    else_pc: stored_else,
                }) = ctrl_stack.last_mut()
                else {
                    return Err(WasmError::InvalidModule(
                        "unexpected 'else' without matching 'if'".to_owned(),
                    ));
                };
                if stored_else.is_some() {
                    return Err(WasmError::InvalidModule(
                        "duplicate 'else' inside 'if' block".to_owned(),
                    ));
                }
                *stored_else = Some(else_pc);
                if let Some(Instr::If {
                    else_pc: if_else_pc,
                    ..
                }) = instrs.get_mut(*start_pc)
                {
                    *if_else_pc = else_pc;
                }
                Instr::Else { end_pc: 0 }
            }
            0x0b => {
                let end_pc = instrs.len();
                let popped = ctrl_stack.pop().ok_or_else(|| {
                    WasmError::InvalidModule("unexpected 'end' opcode".to_owned())
                })?;
                match popped {
                    ParseControlKind::Function => {
                        instrs.push(Instr::End);
                        break;
                    }
                    ParseControlKind::Block { start_pc } => {
                        if let Some(Instr::Block {
                            end_pc: blk_end, ..
                        }) = instrs.get_mut(start_pc)
                        {
                            *blk_end = end_pc;
                        }
                    }
                    ParseControlKind::Loop { start_pc } => {
                        if let Some(Instr::Loop { end_pc: lp_end, .. }) = instrs.get_mut(start_pc) {
                            *lp_end = end_pc;
                        }
                    }
                    ParseControlKind::If { start_pc, else_pc } => {
                        if let Some(Instr::If {
                            else_pc: if_else,
                            end_pc: if_end,
                            ..
                        }) = instrs.get_mut(start_pc)
                        {
                            *if_end = end_pc;
                            if else_pc.is_none() {
                                *if_else = end_pc;
                            }
                        }
                        if let Some(epc) = else_pc
                            && let Some(Instr::Else { end_pc: e_end }) = instrs.get_mut(epc)
                        {
                            *e_end = end_pc;
                        }
                    }
                }
                Instr::End
            }
            0x0c => Instr::Br(cur.read_var_u32()?),
            0x0d => Instr::BrIf(cur.read_var_u32()?),
            0x0e => {
                let cnt = cur.read_var_u32()? as usize;
                let mut targets = Vec::with_capacity(cnt.min(1_024));
                for _ in 0..cnt {
                    targets.push(cur.read_var_u32()?);
                }
                let default = cur.read_var_u32()?;
                Instr::BrTable { targets, default }
            }
            0x0f => Instr::Return,
            0x10 => Instr::Call(cur.read_var_u32()?),
            0x11 => {
                let type_idx = cur.read_var_u32()?;
                let table_idx = cur.read_var_u32()?;
                Instr::CallIndirect {
                    type_idx,
                    table_idx,
                }
            }
            0x1a => Instr::Drop,
            0x1b => Instr::Select,
            0x20 => Instr::LocalGet(cur.read_var_u32()?),
            0x21 => Instr::LocalSet(cur.read_var_u32()?),
            0x22 => Instr::LocalTee(cur.read_var_u32()?),
            0x23 => Instr::GlobalGet(cur.read_var_u32()?),
            0x24 => Instr::GlobalSet(cur.read_var_u32()?),
            0x28 => Instr::I32Load(cur.read_memarg()?),
            0x29 => Instr::I64Load(cur.read_memarg()?),
            0x2a => Instr::F32Load(cur.read_memarg()?),
            0x2b => Instr::F64Load(cur.read_memarg()?),
            0x2c => Instr::I32Load8S(cur.read_memarg()?),
            0x2d => Instr::I32Load8U(cur.read_memarg()?),
            0x2e => Instr::I32Load16S(cur.read_memarg()?),
            0x2f => Instr::I32Load16U(cur.read_memarg()?),
            0x30 => Instr::I64Load8S(cur.read_memarg()?),
            0x31 => Instr::I64Load8U(cur.read_memarg()?),
            0x32 => Instr::I64Load16S(cur.read_memarg()?),
            0x33 => Instr::I64Load16U(cur.read_memarg()?),
            0x34 => Instr::I64Load32S(cur.read_memarg()?),
            0x35 => Instr::I64Load32U(cur.read_memarg()?),
            0x36 => Instr::I32Store(cur.read_memarg()?),
            0x37 => Instr::I64Store(cur.read_memarg()?),
            0x38 => Instr::F32Store(cur.read_memarg()?),
            0x39 => Instr::F64Store(cur.read_memarg()?),
            0x3a => Instr::I32Store8(cur.read_memarg()?),
            0x3b => Instr::I32Store16(cur.read_memarg()?),
            0x3c => Instr::I64Store8(cur.read_memarg()?),
            0x3d => Instr::I64Store16(cur.read_memarg()?),
            0x3e => Instr::I64Store32(cur.read_memarg()?),
            0x3f => {
                let zero = cur.read_u8()?;
                if zero != 0x00 {
                    return Err(WasmError::InvalidModule(
                        "expected 0x00 after memory.size".to_owned(),
                    ));
                }
                Instr::MemorySize
            }
            0x40 => {
                let zero = cur.read_u8()?;
                if zero != 0x00 {
                    return Err(WasmError::InvalidModule(
                        "expected 0x00 after memory.grow".to_owned(),
                    ));
                }
                Instr::MemoryGrow
            }
            0x41 => Instr::I32Const(cur.read_var_i32()?),
            0x42 => Instr::I64Const(cur.read_var_i64()?),
            0x43 => Instr::F32Const(u32::from_le_bytes(cur.read_exact::<4>()?)),
            0x44 => Instr::F64Const(u64::from_le_bytes(cur.read_exact::<8>()?)),
            0x45 => Instr::I32Eqz,
            0x46 => Instr::I32Eq,
            0x47 => Instr::I32Ne,
            0x48 => Instr::I32LtS,
            0x49 => Instr::I32LtU,
            0x4a => Instr::I32GtS,
            0x4b => Instr::I32GtU,
            0x4c => Instr::I32LeS,
            0x4d => Instr::I32LeU,
            0x4e => Instr::I32GeS,
            0x4f => Instr::I32GeU,
            0x50 => Instr::I64Eqz,
            0x51 => Instr::I64Eq,
            0x52 => Instr::I64Ne,
            0x53 => Instr::I64LtS,
            0x54 => Instr::I64LtU,
            0x55 => Instr::I64GtS,
            0x56 => Instr::I64GtU,
            0x57 => Instr::I64LeS,
            0x58 => Instr::I64LeU,
            0x59 => Instr::I64GeS,
            0x5a => Instr::I64GeU,
            0x67 => Instr::I32Clz,
            0x68 => Instr::I32Ctz,
            0x69 => Instr::I32Popcnt,
            0x6a => Instr::I32Add,
            0x6b => Instr::I32Sub,
            0x6c => Instr::I32Mul,
            0x6d => Instr::I32DivS,
            0x6e => Instr::I32DivU,
            0x6f => Instr::I32RemS,
            0x70 => Instr::I32RemU,
            0x71 => Instr::I32And,
            0x72 => Instr::I32Or,
            0x73 => Instr::I32Xor,
            0x74 => Instr::I32Shl,
            0x75 => Instr::I32ShrS,
            0x76 => Instr::I32ShrU,
            0x77 => Instr::I32Rotl,
            0x78 => Instr::I32Rotr,
            0x79 => Instr::I64Clz,
            0x7a => Instr::I64Ctz,
            0x7b => Instr::I64Popcnt,
            0x7c => Instr::I64Add,
            0x7d => Instr::I64Sub,
            0x7e => Instr::I64Mul,
            0x7f => Instr::I64DivS,
            0x80 => Instr::I64DivU,
            0x81 => Instr::I64RemS,
            0x82 => Instr::I64RemU,
            0x83 => Instr::I64And,
            0x84 => Instr::I64Or,
            0x85 => Instr::I64Xor,
            0x86 => Instr::I64Shl,
            0x87 => Instr::I64ShrS,
            0x88 => Instr::I64ShrU,
            0x89 => Instr::I64Rotl,
            0x8a => Instr::I64Rotr,
            0x92 => Instr::F32Add,
            0x93 => Instr::F32Sub,
            0x94 => Instr::F32Mul,
            0x95 => Instr::F32Div,
            0xa0 => Instr::F64Add,
            0xa1 => Instr::F64Sub,
            0xa2 => Instr::F64Mul,
            0xa3 => Instr::F64Div,
            0xa7 => Instr::I32WrapI64,
            0xac => Instr::I64ExtendI32S,
            0xad => Instr::I64ExtendI32U,
            0xc0 => Instr::I32Extend8S,
            0xc1 => Instr::I32Extend16S,
            0xc2 => Instr::I64Extend8S,
            0xc3 => Instr::I64Extend16S,
            0xc4 => Instr::I64Extend32S,
            other => {
                return Err(WasmError::InvalidModule(format!(
                    "unsupported or unknown wasm opcode {other:#x}"
                )));
            }
        };
        instrs.push(instr);
    }

    if !ctrl_stack.is_empty() {
        return Err(WasmError::InvalidModule(
            "unclosed block in wasm function body".to_owned(),
        ));
    }
    cur.ensure_eof("function body")?;

    Ok(FuncBody { locals, instrs })
}

// ============================================================================
// Deterministic Stack-Machine Interpreter + `proxy-wasm` Host ABI
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
}

impl Value {
    const fn default_for(vt: ValType) -> Self {
        match vt {
            ValType::I32 => Self::I32(0),
            ValType::I64 => Self::I64(0),
            ValType::F32 => Self::F32(0),
            ValType::F64 => Self::F64(0),
        }
    }

    fn as_i32(self) -> Result<i32, WasmError> {
        match self {
            Self::I32(v) => Ok(v),
            _ => Err(WasmError::Trap("type mismatch: expected i32".to_owned())),
        }
    }

    fn as_i64(self) -> Result<i64, WasmError> {
        match self {
            Self::I64(v) => Ok(v),
            _ => Err(WasmError::Trap("type mismatch: expected i64".to_owned())),
        }
    }

    fn as_f32(self) -> Result<f32, WasmError> {
        match self {
            Self::F32(bits) => Ok(f32::from_bits(bits)),
            _ => Err(WasmError::Trap("type mismatch: expected f32".to_owned())),
        }
    }

    fn as_f64(self) -> Result<f64, WasmError> {
        match self {
            Self::F64(bits) => Ok(f64::from_bits(bits)),
            _ => Err(WasmError::Trap("type mismatch: expected f64".to_owned())),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Label {
    target_pc: usize,
    arity: usize,
    stack_height: usize,
}

struct WasmInstance<'a> {
    module: &'a WasmModule,
    memory: Vec<u8>,
    max_memory_pages: u32,
    globals: Vec<Value>,
    table: Vec<Option<u32>>,
    stack: Vec<Value>,
    fuel_limit: u64,
    fuel_remaining: u64,
    call_depth: usize,
}

impl<'a> WasmInstance<'a> {
    fn instantiate(module: &'a WasmModule, fuel_limit: u64) -> Result<Self, WasmError> {
        let initial_bytes = usize::try_from(module.initial_memory_pages)
            .ok()
            .and_then(|p| p.checked_mul(WASM_PAGE_SIZE))
            .ok_or_else(|| WasmError::InvalidModule("memory size overflow".to_owned()))?;
        if initial_bytes > (MAX_WASM_MEMORY_PAGES as usize) * WASM_PAGE_SIZE {
            return Err(WasmError::InvalidModule(
                "initial memory exceeds 1 MiB cap".to_owned(),
            ));
        }
        let memory = vec![0u8; initial_bytes];

        let mut globals = Vec::with_capacity(module.globals.len());
        for g in &module.globals {
            let val = eval_const_expr(&g.init, &globals)?;
            let _ = g.val_type;
            let _ = g.mutable;
            globals.push(val);
        }

        let mut table = vec![None; module.initial_table_len as usize];
        for elem in &module.elements {
            if elem.table_idx != 0 {
                return Err(WasmError::InvalidModule(
                    "non-zero table index unsupported".to_owned(),
                ));
            }
            let offset_val = eval_const_expr(&elem.offset, &globals)?.as_i32()?;
            let start = usize::try_from(offset_val)
                .map_err(|_| WasmError::InvalidModule("negative element offset".to_owned()))?;
            let needed = start.saturating_add(elem.func_indices.len());
            if needed > table.len() {
                if needed > 4_096 {
                    return Err(WasmError::InvalidModule(
                        "element segment exceeds table cap".to_owned(),
                    ));
                }
                table.resize(needed, None);
            }
            for (i, &fn_idx) in elem.func_indices.iter().enumerate() {
                if let Some(slot) = table.get_mut(start + i) {
                    *slot = Some(fn_idx);
                }
            }
        }

        let mut inst = Self {
            module,
            memory,
            max_memory_pages: module.max_memory_pages.min(MAX_WASM_MEMORY_PAGES),
            globals,
            table,
            stack: Vec::with_capacity(64),
            fuel_limit,
            fuel_remaining: fuel_limit,
            call_depth: 0,
        };

        for seg in &module.data {
            if seg.mem_idx != 0 {
                return Err(WasmError::InvalidModule(
                    "non-zero memory index unsupported".to_owned(),
                ));
            }
            let offset_val = eval_const_expr(&seg.offset, &inst.globals)?.as_i32()?;
            let addr = usize::try_from(offset_val).map_err(|_| WasmError::MemoryOutOfBounds {
                offset: 0,
                len: seg.bytes.len(),
                mem_len: inst.memory.len(),
            })?;
            inst.mem_write(addr, &seg.bytes)?;
        }

        Ok(inst)
    }

    fn has_export(&self, name: &str) -> bool {
        matches!(self.module.exports.get(name), Some(ExportTarget::Func(_)))
    }

    fn call_export(
        &mut self,
        name: &str,
        args: &[Value],
        host: &mut HostContext<'_>,
    ) -> Result<Vec<Value>, WasmError> {
        let Some(ExportTarget::Func(func_idx)) = self.module.exports.get(name).copied() else {
            return Err(WasmError::Trap(format!(
                "missing exported function '{name}'"
            )));
        };
        self.call_func_idx(func_idx, args, host)
    }

    fn call_func_idx(
        &mut self,
        func_idx: u32,
        args: &[Value],
        host: &mut HostContext<'_>,
    ) -> Result<Vec<Value>, WasmError> {
        let ftype = self.module.func_type(func_idx)?;
        if args.len() != ftype.params.len() {
            return Err(WasmError::Trap(format!(
                "function argument arity mismatch: expected {}, got {}",
                ftype.params.len(),
                args.len()
            )));
        }
        for &arg in args {
            self.push(arg)?;
        }
        self.invoke_func(func_idx, host)?;
        let res_len = ftype.results.len();
        let mut results = Vec::with_capacity(res_len);
        for _ in 0..res_len {
            results.push(self.pop()?);
        }
        results.reverse();
        Ok(results)
    }

    #[inline]
    fn consume_fuel(&mut self) -> Result<(), WasmError> {
        if self.fuel_remaining == 0 {
            return Err(WasmError::OutOfFuel {
                limit: self.fuel_limit,
            });
        }
        self.fuel_remaining -= 1;
        Ok(())
    }

    #[inline]
    fn push(&mut self, v: Value) -> Result<(), WasmError> {
        if self.stack.len() >= MAX_WASM_VALUE_STACK {
            return Err(WasmError::Trap("wasm operand stack overflow".to_owned()));
        }
        self.stack.push(v);
        Ok(())
    }

    #[inline]
    fn pop(&mut self) -> Result<Value, WasmError> {
        self.stack
            .pop()
            .ok_or_else(|| WasmError::Trap("wasm operand stack underflow".to_owned()))
    }

    #[inline]
    fn pop_i32(&mut self) -> Result<i32, WasmError> {
        self.pop()?.as_i32()
    }

    #[inline]
    fn pop_i64(&mut self) -> Result<i64, WasmError> {
        self.pop()?.as_i64()
    }

    fn effective_addr(base: i32, offset: u32) -> Result<usize, WasmError> {
        let base_u = u32::from_ne_bytes(base.to_ne_bytes()) as u64;
        let addr = base_u + u64::from(offset);
        usize::try_from(addr).map_err(|_| WasmError::MemoryOutOfBounds {
            offset: usize::MAX,
            len: 0,
            mem_len: 0,
        })
    }

    fn mem_read(&self, addr: usize, len: usize) -> Result<&[u8], WasmError> {
        let mem_len = self.memory.len();
        let end = addr.checked_add(len).ok_or(WasmError::MemoryOutOfBounds {
            offset: addr,
            len,
            mem_len,
        })?;
        self.memory
            .get(addr..end)
            .ok_or(WasmError::MemoryOutOfBounds {
                offset: addr,
                len,
                mem_len,
            })
    }

    fn mem_write(&mut self, addr: usize, data: &[u8]) -> Result<(), WasmError> {
        let mem_len = self.memory.len();
        let len = data.len();
        let end = addr.checked_add(len).ok_or(WasmError::MemoryOutOfBounds {
            offset: addr,
            len,
            mem_len,
        })?;
        let slot = self
            .memory
            .get_mut(addr..end)
            .ok_or(WasmError::MemoryOutOfBounds {
                offset: addr,
                len,
                mem_len,
            })?;
        slot.copy_from_slice(data);
        Ok(())
    }

    fn read_fixed<const N: usize>(&self, addr: usize) -> Result<[u8; N], WasmError> {
        let slice = self.mem_read(addr, N)?;
        let mut buf = [0u8; N];
        buf.copy_from_slice(slice);
        Ok(buf)
    }

    fn mem_read_utf8(&self, ptr: i32, len: i32) -> Result<String, WasmError> {
        let addr = usize::try_from(ptr).map_err(|_| WasmError::MemoryOutOfBounds {
            offset: 0,
            len: 0,
            mem_len: self.memory.len(),
        })?;
        let ulen = usize::try_from(len).map_err(|_| WasmError::MemoryOutOfBounds {
            offset: addr,
            len: 0,
            mem_len: self.memory.len(),
        })?;
        let bytes = self.mem_read(addr, ulen)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| WasmError::Trap("non-UTF8 string passed from wasm guest".to_owned()))
    }

    fn write_i32_le(&mut self, ptr: i32, val: i32) -> Result<(), WasmError> {
        let addr = usize::try_from(ptr).map_err(|_| WasmError::MemoryOutOfBounds {
            offset: 0,
            len: 4,
            mem_len: self.memory.len(),
        })?;
        self.mem_write(addr, &val.to_le_bytes())
    }

    fn guest_alloc(&mut self, size: usize, host: &mut HostContext<'_>) -> Result<i32, WasmError> {
        let size_i32 =
            i32::try_from(size).map_err(|_| WasmError::Trap("allocation too large".to_owned()))?;
        let alloc_fn = if self.has_export("proxy_on_memory_allocate") {
            "proxy_on_memory_allocate"
        } else if self.has_export("malloc") {
            "malloc"
        } else {
            return Err(WasmError::Trap(
                "guest must export proxy_on_memory_allocate or malloc".to_owned(),
            ));
        };
        let res = self.call_export(alloc_fn, &[Value::I32(size_i32)], host)?;
        match res.first() {
            Some(Value::I32(ptr)) if *ptr >= 0 => Ok(*ptr),
            _ => Err(WasmError::Trap(
                "guest allocator returned invalid pointer".to_owned(),
            )),
        }
    }

    fn invoke_func(&mut self, func_idx: u32, host: &mut HostContext<'_>) -> Result<(), WasmError> {
        if self.call_depth >= MAX_WASM_CALL_DEPTH {
            return Err(WasmError::Trap("wasm call stack overflow".to_owned()));
        }

        let idx = func_idx as usize;
        if idx < self.module.imported_func_count {
            return self.invoke_import(idx, host);
        }

        let local_idx = idx - self.module.imported_func_count;
        let ftype = self.module.func_type(func_idx)?;
        let body = self
            .module
            .bodies
            .get(local_idx)
            .ok_or_else(|| WasmError::Trap("function body out of bounds".to_owned()))?;

        let param_cnt = ftype.params.len();
        let result_cnt = ftype.results.len();
        let entry_stack_height = self
            .stack
            .len()
            .checked_sub(param_cnt)
            .ok_or_else(|| WasmError::Trap("stack underflow at function call".to_owned()))?;

        let mut locals = Vec::with_capacity(param_cnt + 16);
        let drained: Vec<Value> = self.stack.drain(entry_stack_height..).collect();
        locals.extend(drained);
        for &(count, vt) in &body.locals {
            for _ in 0..count {
                locals.push(Value::default_for(vt));
            }
        }

        self.call_depth += 1;
        let run_res = self.exec_body(body, &mut locals, entry_stack_height, result_cnt, host);
        self.call_depth -= 1;
        run_res
    }

    fn exec_body(
        &mut self,
        body: &FuncBody,
        locals: &mut [Value],
        entry_stack_height: usize,
        func_result_cnt: usize,
        host: &mut HostContext<'_>,
    ) -> Result<(), WasmError> {
        let mut labels: Vec<Label> = Vec::new();
        let mut pc = 0usize;

        while let Some(instr) = body.instrs.get(pc) {
            self.consume_fuel()?;

            match instr {
                Instr::Unreachable => {
                    return Err(WasmError::Trap("executed wasm unreachable".to_owned()));
                }
                Instr::Nop => {
                    pc += 1;
                }
                Instr::Block { block_type, end_pc } => {
                    let (p_cnt, r_cnt) = self.module.block_arity(*block_type)?;
                    let base = self.stack.len().saturating_sub(p_cnt);
                    labels.push(Label {
                        target_pc: *end_pc + 1,
                        arity: r_cnt,
                        stack_height: base,
                    });
                    pc += 1;
                }
                Instr::Loop { block_type, .. } => {
                    let (p_cnt, _) = self.module.block_arity(*block_type)?;
                    let base = self.stack.len().saturating_sub(p_cnt);
                    labels.push(Label {
                        target_pc: pc,
                        arity: p_cnt,
                        stack_height: base,
                    });
                    pc += 1;
                }
                Instr::If {
                    block_type,
                    else_pc,
                    end_pc,
                } => {
                    let cond = self.pop_i32()?;
                    let (p_cnt, r_cnt) = self.module.block_arity(*block_type)?;
                    let base = self.stack.len().saturating_sub(p_cnt);
                    if cond != 0 {
                        labels.push(Label {
                            target_pc: *end_pc + 1,
                            arity: r_cnt,
                            stack_height: base,
                        });
                        pc += 1;
                    } else if *else_pc < *end_pc {
                        labels.push(Label {
                            target_pc: *end_pc + 1,
                            arity: r_cnt,
                            stack_height: base,
                        });
                        pc = *else_pc + 1;
                    } else {
                        pc = *end_pc + 1;
                    }
                }
                Instr::Else { end_pc } => {
                    labels.pop();
                    pc = *end_pc + 1;
                }
                Instr::End => {
                    if labels.pop().is_none() {
                        if self.stack.len() != entry_stack_height.saturating_add(func_result_cnt) {
                            return Err(WasmError::Trap(format!(
                                "function result stack arity mismatch: expected {}, got {}",
                                func_result_cnt,
                                self.stack.len().saturating_sub(entry_stack_height)
                            )));
                        }
                        break;
                    }
                    pc += 1;
                }
                Instr::Br(depth) => {
                    if !self.branch_to(
                        *depth,
                        &mut labels,
                        &mut pc,
                        entry_stack_height,
                        func_result_cnt,
                    )? {
                        return Ok(());
                    }
                }
                Instr::BrIf(depth) => {
                    let cond = self.pop_i32()?;
                    if cond != 0 {
                        if !self.branch_to(
                            *depth,
                            &mut labels,
                            &mut pc,
                            entry_stack_height,
                            func_result_cnt,
                        )? {
                            return Ok(());
                        }
                    } else {
                        pc += 1;
                    }
                }
                Instr::BrTable { targets, default } => {
                    let idx = self.pop_i32()? as u32 as usize;
                    let depth = targets.get(idx).copied().unwrap_or(*default);
                    if !self.branch_to(
                        depth,
                        &mut labels,
                        &mut pc,
                        entry_stack_height,
                        func_result_cnt,
                    )? {
                        return Ok(());
                    }
                }
                Instr::Return => {
                    self.unwind_to(entry_stack_height, func_result_cnt)?;
                    return Ok(());
                }
                Instr::Call(target) => {
                    self.invoke_func(*target, host)?;
                    pc += 1;
                }
                Instr::CallIndirect {
                    type_idx,
                    table_idx,
                } => {
                    if *table_idx != 0 {
                        return Err(WasmError::Trap("invalid table index".to_owned()));
                    }
                    let elem_idx = self.pop_i32()? as u32 as usize;
                    let fn_idx =
                        self.table.get(elem_idx).copied().flatten().ok_or_else(|| {
                            WasmError::Trap("uninitialized table element".to_owned())
                        })?;
                    let actual_type = self.module.func_type(fn_idx)?;
                    let expected_type = self
                        .module
                        .types
                        .get(*type_idx as usize)
                        .ok_or_else(|| WasmError::Trap("invalid indirect type".to_owned()))?;
                    if actual_type != expected_type {
                        return Err(WasmError::Trap(
                            "indirect call signature mismatch".to_owned(),
                        ));
                    }
                    self.invoke_func(fn_idx, host)?;
                    pc += 1;
                }
                Instr::Drop => {
                    let _ = self.pop()?;
                    pc += 1;
                }
                Instr::Select => {
                    let c = self.pop_i32()?;
                    let v2 = self.pop()?;
                    let v1 = self.pop()?;
                    self.push(if c != 0 { v1 } else { v2 })?;
                    pc += 1;
                }
                Instr::LocalGet(idx) => {
                    let v = locals
                        .get(*idx as usize)
                        .copied()
                        .ok_or_else(|| WasmError::Trap("local index out of bounds".to_owned()))?;
                    self.push(v)?;
                    pc += 1;
                }
                Instr::LocalSet(idx) => {
                    let v = self.pop()?;
                    let slot = locals
                        .get_mut(*idx as usize)
                        .ok_or_else(|| WasmError::Trap("local index out of bounds".to_owned()))?;
                    *slot = v;
                    pc += 1;
                }
                Instr::LocalTee(idx) => {
                    let v = self
                        .stack
                        .last()
                        .copied()
                        .ok_or_else(|| WasmError::Trap("stack underflow".to_owned()))?;
                    let slot = locals
                        .get_mut(*idx as usize)
                        .ok_or_else(|| WasmError::Trap("local index out of bounds".to_owned()))?;
                    *slot = v;
                    pc += 1;
                }
                Instr::GlobalGet(idx) => {
                    let v =
                        self.globals.get(*idx as usize).copied().ok_or_else(|| {
                            WasmError::Trap("global index out of bounds".to_owned())
                        })?;
                    self.push(v)?;
                    pc += 1;
                }
                Instr::GlobalSet(idx) => {
                    let spec =
                        self.module.globals.get(*idx as usize).ok_or_else(|| {
                            WasmError::Trap("global index out of bounds".to_owned())
                        })?;
                    if !spec.mutable {
                        return Err(WasmError::Trap(format!(
                            "cannot write immutable global {idx}"
                        )));
                    }
                    let v = self.pop()?;
                    let slot = self
                        .globals
                        .get_mut(*idx as usize)
                        .ok_or_else(|| WasmError::Trap("global index out of bounds".to_owned()))?;
                    *slot = v;
                    pc += 1;
                }
                Instr::I32Load(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let bytes = self.read_fixed::<4>(addr)?;
                    self.push(Value::I32(i32::from_le_bytes(bytes)))?;
                    pc += 1;
                }
                Instr::I64Load(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let bytes = self.read_fixed::<8>(addr)?;
                    self.push(Value::I64(i64::from_le_bytes(bytes)))?;
                    pc += 1;
                }
                Instr::F32Load(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let bytes = self.read_fixed::<4>(addr)?;
                    self.push(Value::F32(u32::from_le_bytes(bytes)))?;
                    pc += 1;
                }
                Instr::F64Load(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let bytes = self.read_fixed::<8>(addr)?;
                    self.push(Value::F64(u64::from_le_bytes(bytes)))?;
                    pc += 1;
                }
                Instr::I32Load8S(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<1>(addr)?;
                    let signed = i8::from_le_bytes(b);
                    self.push(Value::I32(i32::from(signed)))?;
                    pc += 1;
                }
                Instr::I32Load8U(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<1>(addr)?;
                    let byte = b.first().copied().unwrap_or(0);
                    self.push(Value::I32(i32::from(byte)))?;
                    pc += 1;
                }
                Instr::I32Load16S(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<2>(addr)?;
                    self.push(Value::I32(i32::from(i16::from_le_bytes(b))))?;
                    pc += 1;
                }
                Instr::I32Load16U(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<2>(addr)?;
                    self.push(Value::I32(i32::from(u16::from_le_bytes(b))))?;
                    pc += 1;
                }
                Instr::I64Load8S(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<1>(addr)?;
                    self.push(Value::I64(i64::from(i8::from_le_bytes(b))))?;
                    pc += 1;
                }
                Instr::I64Load8U(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<1>(addr)?;
                    self.push(Value::I64(i64::from(b.first().copied().unwrap_or(0))))?;
                    pc += 1;
                }
                Instr::I64Load16S(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<2>(addr)?;
                    self.push(Value::I64(i64::from(i16::from_le_bytes(b))))?;
                    pc += 1;
                }
                Instr::I64Load16U(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<2>(addr)?;
                    self.push(Value::I64(i64::from(u16::from_le_bytes(b))))?;
                    pc += 1;
                }
                Instr::I64Load32S(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<4>(addr)?;
                    self.push(Value::I64(i64::from(i32::from_le_bytes(b))))?;
                    pc += 1;
                }
                Instr::I64Load32U(ma) => {
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    let b = self.read_fixed::<4>(addr)?;
                    self.push(Value::I64(i64::from(u32::from_le_bytes(b))))?;
                    pc += 1;
                }
                Instr::I32Store(ma) => {
                    let v = self.pop_i32()?;
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &v.to_le_bytes())?;
                    pc += 1;
                }
                Instr::I64Store(ma) => {
                    let v = self.pop_i64()?;
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &v.to_le_bytes())?;
                    pc += 1;
                }
                Instr::F32Store(ma) => {
                    let Value::F32(bits) = self.pop()? else {
                        return Err(WasmError::Trap("expected f32".to_owned()));
                    };
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &bits.to_le_bytes())?;
                    pc += 1;
                }
                Instr::F64Store(ma) => {
                    let Value::F64(bits) = self.pop()? else {
                        return Err(WasmError::Trap("expected f64".to_owned()));
                    };
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &bits.to_le_bytes())?;
                    pc += 1;
                }
                Instr::I32Store8(ma) => {
                    let v = self.pop_i32()?;
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &[v as u8])?;
                    pc += 1;
                }
                Instr::I32Store16(ma) => {
                    let v = self.pop_i32()?;
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &(v as u16).to_le_bytes())?;
                    pc += 1;
                }
                Instr::I64Store8(ma) => {
                    let v = self.pop_i64()?;
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &[v as u8])?;
                    pc += 1;
                }
                Instr::I64Store16(ma) => {
                    let v = self.pop_i64()?;
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &(v as u16).to_le_bytes())?;
                    pc += 1;
                }
                Instr::I64Store32(ma) => {
                    let v = self.pop_i64()?;
                    let addr = Self::effective_addr(self.pop_i32()?, ma.offset)?;
                    self.mem_write(addr, &(v as u32).to_le_bytes())?;
                    pc += 1;
                }
                Instr::MemorySize => {
                    let pages = i32::try_from(self.memory.len() / WASM_PAGE_SIZE).unwrap_or(0);
                    self.push(Value::I32(pages))?;
                    pc += 1;
                }
                Instr::MemoryGrow => {
                    let delta = self.pop_i32()?;
                    let old_pages = u32::try_from(self.memory.len() / WASM_PAGE_SIZE).unwrap_or(0);
                    let res = match u32::try_from(delta) {
                        Ok(d) => match old_pages.checked_add(d) {
                            Some(new_pages) if new_pages <= self.max_memory_pages => {
                                let new_len = (new_pages as usize) * WASM_PAGE_SIZE;
                                self.memory.resize(new_len, 0);
                                i32::try_from(old_pages).unwrap_or(-1)
                            }
                            _ => -1,
                        },
                        Err(_) => -1,
                    };
                    self.push(Value::I32(res))?;
                    pc += 1;
                }
                Instr::I32Const(v) => {
                    self.push(Value::I32(*v))?;
                    pc += 1;
                }
                Instr::I64Const(v) => {
                    self.push(Value::I64(*v))?;
                    pc += 1;
                }
                Instr::F32Const(bits) => {
                    self.push(Value::F32(*bits))?;
                    pc += 1;
                }
                Instr::F64Const(bits) => {
                    self.push(Value::F64(*bits))?;
                    pc += 1;
                }
                Instr::I32Eqz => {
                    let a = self.pop_i32()?;
                    self.push(Value::I32(i32::from(a == 0)))?;
                    pc += 1;
                }
                Instr::I32Eq => self.binop_i32(&mut pc, |a, b| i32::from(a == b))?,
                Instr::I32Ne => self.binop_i32(&mut pc, |a, b| i32::from(a != b))?,
                Instr::I32LtS => self.binop_i32(&mut pc, |a, b| i32::from(a < b))?,
                Instr::I32LtU => {
                    self.binop_i32(&mut pc, |a, b| i32::from((a as u32) < (b as u32)))?
                }
                Instr::I32GtS => self.binop_i32(&mut pc, |a, b| i32::from(a > b))?,
                Instr::I32GtU => {
                    self.binop_i32(&mut pc, |a, b| i32::from((a as u32) > (b as u32)))?
                }
                Instr::I32LeS => self.binop_i32(&mut pc, |a, b| i32::from(a <= b))?,
                Instr::I32LeU => {
                    self.binop_i32(&mut pc, |a, b| i32::from((a as u32) <= (b as u32)))?
                }
                Instr::I32GeS => self.binop_i32(&mut pc, |a, b| i32::from(a >= b))?,
                Instr::I32GeU => {
                    self.binop_i32(&mut pc, |a, b| i32::from((a as u32) >= (b as u32)))?
                }
                Instr::I64Eqz => {
                    let a = self.pop_i64()?;
                    self.push(Value::I32(i32::from(a == 0)))?;
                    pc += 1;
                }
                Instr::I64Eq => self.cmp_i64(&mut pc, |a, b| a == b)?,
                Instr::I64Ne => self.cmp_i64(&mut pc, |a, b| a != b)?,
                Instr::I64LtS => self.cmp_i64(&mut pc, |a, b| a < b)?,
                Instr::I64LtU => self.cmp_i64(&mut pc, |a, b| (a as u64) < (b as u64))?,
                Instr::I64GtS => self.cmp_i64(&mut pc, |a, b| a > b)?,
                Instr::I64GtU => self.cmp_i64(&mut pc, |a, b| (a as u64) > (b as u64))?,
                Instr::I64LeS => self.cmp_i64(&mut pc, |a, b| a <= b)?,
                Instr::I64LeU => self.cmp_i64(&mut pc, |a, b| (a as u64) <= (b as u64))?,
                Instr::I64GeS => self.cmp_i64(&mut pc, |a, b| a >= b)?,
                Instr::I64GeU => self.cmp_i64(&mut pc, |a, b| (a as u64) >= (b as u64))?,
                Instr::I32Clz => {
                    let a = self.pop_i32()?;
                    self.push(Value::I32(a.leading_zeros() as i32))?;
                    pc += 1;
                }
                Instr::I32Ctz => {
                    let a = self.pop_i32()?;
                    self.push(Value::I32(a.trailing_zeros() as i32))?;
                    pc += 1;
                }
                Instr::I32Popcnt => {
                    let a = self.pop_i32()?;
                    self.push(Value::I32(a.count_ones() as i32))?;
                    pc += 1;
                }
                Instr::I32Add => self.binop_i32(&mut pc, i32::wrapping_add)?,
                Instr::I32Sub => self.binop_i32(&mut pc, i32::wrapping_sub)?,
                Instr::I32Mul => self.binop_i32(&mut pc, i32::wrapping_mul)?,
                Instr::I32DivS => {
                    let b = self.pop_i32()?;
                    let a = self.pop_i32()?;
                    if b == 0 {
                        return Err(WasmError::Trap("integer divide by zero".to_owned()));
                    }
                    let res = a
                        .checked_div(b)
                        .ok_or_else(|| WasmError::Trap("integer overflow".to_owned()))?;
                    self.push(Value::I32(res))?;
                    pc += 1;
                }
                Instr::I32DivU => {
                    let b = self.pop_i32()? as u32;
                    let a = self.pop_i32()? as u32;
                    let res = a
                        .checked_div(b)
                        .ok_or_else(|| WasmError::Trap("integer divide by zero".to_owned()))?;
                    self.push(Value::I32(res as i32))?;
                    pc += 1;
                }
                Instr::I32RemS => {
                    let b = self.pop_i32()?;
                    let a = self.pop_i32()?;
                    if b == 0 {
                        return Err(WasmError::Trap("integer divide by zero".to_owned()));
                    }
                    self.push(Value::I32(a.wrapping_rem(b)))?;
                    pc += 1;
                }
                Instr::I32RemU => {
                    let b = self.pop_i32()? as u32;
                    let a = self.pop_i32()? as u32;
                    let res = a
                        .checked_rem(b)
                        .ok_or_else(|| WasmError::Trap("integer divide by zero".to_owned()))?;
                    self.push(Value::I32(res as i32))?;
                    pc += 1;
                }
                Instr::I32And => self.binop_i32(&mut pc, |a, b| a & b)?,
                Instr::I32Or => self.binop_i32(&mut pc, |a, b| a | b)?,
                Instr::I32Xor => self.binop_i32(&mut pc, |a, b| a ^ b)?,
                Instr::I32Shl => self.binop_i32(&mut pc, |a, b| a.wrapping_shl(b as u32))?,
                Instr::I32ShrS => self.binop_i32(&mut pc, |a, b| a.wrapping_shr(b as u32))?,
                Instr::I32ShrU => {
                    self.binop_i32(&mut pc, |a, b| ((a as u32).wrapping_shr(b as u32)) as i32)?
                }
                Instr::I32Rotl => self.binop_i32(&mut pc, |a, b| a.rotate_left(b as u32))?,
                Instr::I32Rotr => self.binop_i32(&mut pc, |a, b| a.rotate_right(b as u32))?,
                Instr::I64Clz => {
                    let a = self.pop_i64()?;
                    self.push(Value::I64(a.leading_zeros() as i64))?;
                    pc += 1;
                }
                Instr::I64Ctz => {
                    let a = self.pop_i64()?;
                    self.push(Value::I64(a.trailing_zeros() as i64))?;
                    pc += 1;
                }
                Instr::I64Popcnt => {
                    let a = self.pop_i64()?;
                    self.push(Value::I64(a.count_ones() as i64))?;
                    pc += 1;
                }
                Instr::I64Add => self.binop_i64(&mut pc, i64::wrapping_add)?,
                Instr::I64Sub => self.binop_i64(&mut pc, i64::wrapping_sub)?,
                Instr::I64Mul => self.binop_i64(&mut pc, i64::wrapping_mul)?,
                Instr::I64DivS => {
                    let b = self.pop_i64()?;
                    let a = self.pop_i64()?;
                    if b == 0 {
                        return Err(WasmError::Trap("integer divide by zero".to_owned()));
                    }
                    let res = a
                        .checked_div(b)
                        .ok_or_else(|| WasmError::Trap("integer overflow".to_owned()))?;
                    self.push(Value::I64(res))?;
                    pc += 1;
                }
                Instr::I64DivU => {
                    let b = self.pop_i64()? as u64;
                    let a = self.pop_i64()? as u64;
                    let res = a
                        .checked_div(b)
                        .ok_or_else(|| WasmError::Trap("integer divide by zero".to_owned()))?;
                    self.push(Value::I64(res as i64))?;
                    pc += 1;
                }
                Instr::I64RemS => {
                    let b = self.pop_i64()?;
                    let a = self.pop_i64()?;
                    if b == 0 {
                        return Err(WasmError::Trap("integer divide by zero".to_owned()));
                    }
                    self.push(Value::I64(a.wrapping_rem(b)))?;
                    pc += 1;
                }
                Instr::I64RemU => {
                    let b = self.pop_i64()? as u64;
                    let a = self.pop_i64()? as u64;
                    let res = a
                        .checked_rem(b)
                        .ok_or_else(|| WasmError::Trap("integer divide by zero".to_owned()))?;
                    self.push(Value::I64(res as i64))?;
                    pc += 1;
                }
                Instr::I64And => self.binop_i64(&mut pc, |a, b| a & b)?,
                Instr::I64Or => self.binop_i64(&mut pc, |a, b| a | b)?,
                Instr::I64Xor => self.binop_i64(&mut pc, |a, b| a ^ b)?,
                Instr::I64Shl => self.binop_i64(&mut pc, |a, b| a.wrapping_shl(b as u32))?,
                Instr::I64ShrS => self.binop_i64(&mut pc, |a, b| a.wrapping_shr(b as u32))?,
                Instr::I64ShrU => {
                    self.binop_i64(&mut pc, |a, b| ((a as u64).wrapping_shr(b as u32)) as i64)?
                }
                Instr::I64Rotl => self.binop_i64(&mut pc, |a, b| a.rotate_left(b as u32))?,
                Instr::I64Rotr => self.binop_i64(&mut pc, |a, b| a.rotate_right(b as u32))?,
                Instr::I32WrapI64 => {
                    let a = self.pop_i64()?;
                    self.push(Value::I32(a as i32))?;
                    pc += 1;
                }
                Instr::I64ExtendI32S => {
                    let a = self.pop_i32()?;
                    self.push(Value::I64(i64::from(a)))?;
                    pc += 1;
                }
                Instr::I64ExtendI32U => {
                    let a = self.pop_i32()? as u32;
                    self.push(Value::I64(i64::from(a)))?;
                    pc += 1;
                }
                Instr::I32Extend8S => {
                    let a = self.pop_i32()? as i8;
                    self.push(Value::I32(i32::from(a)))?;
                    pc += 1;
                }
                Instr::I32Extend16S => {
                    let a = self.pop_i32()? as i16;
                    self.push(Value::I32(i32::from(a)))?;
                    pc += 1;
                }
                Instr::I64Extend8S => {
                    let a = self.pop_i64()? as i8;
                    self.push(Value::I64(i64::from(a)))?;
                    pc += 1;
                }
                Instr::I64Extend16S => {
                    let a = self.pop_i64()? as i16;
                    self.push(Value::I64(i64::from(a)))?;
                    pc += 1;
                }
                Instr::I64Extend32S => {
                    let a = self.pop_i64()? as i32;
                    self.push(Value::I64(i64::from(a)))?;
                    pc += 1;
                }
                Instr::F32Add | Instr::F32Sub | Instr::F32Mul | Instr::F32Div => {
                    let b = self.pop()?.as_f32()?;
                    let a = self.pop()?.as_f32()?;
                    let res = match instr {
                        Instr::F32Add => a + b,
                        Instr::F32Sub => a - b,
                        Instr::F32Mul => a * b,
                        _ => a / b,
                    };
                    self.push(Value::F32(res.to_bits()))?;
                    pc += 1;
                }
                Instr::F64Add | Instr::F64Sub | Instr::F64Mul | Instr::F64Div => {
                    let b = self.pop()?.as_f64()?;
                    let a = self.pop()?.as_f64()?;
                    let res = match instr {
                        Instr::F64Add => a + b,
                        Instr::F64Sub => a - b,
                        Instr::F64Mul => a * b,
                        _ => a / b,
                    };
                    self.push(Value::F64(res.to_bits()))?;
                    pc += 1;
                }
            }
        }
        if self.stack.len() != entry_stack_height.saturating_add(func_result_cnt) {
            return Err(WasmError::Trap(format!(
                "function result stack arity mismatch: expected {}, got {}",
                func_result_cnt,
                self.stack.len().saturating_sub(entry_stack_height)
            )));
        }
        Ok(())
    }

    fn branch_to(
        &mut self,
        depth: u32,
        labels: &mut Vec<Label>,
        pc: &mut usize,
        entry_stack_height: usize,
        func_result_cnt: usize,
    ) -> Result<bool, WasmError> {
        let depth_usize = depth as usize;
        if depth_usize == labels.len() {
            self.unwind_to(entry_stack_height, func_result_cnt)?;
            return Ok(false);
        }
        let target_idx = labels
            .len()
            .checked_sub(depth_usize + 1)
            .ok_or_else(|| WasmError::Trap("invalid branch label depth".to_owned()))?;
        let label = *labels
            .get(target_idx)
            .ok_or_else(|| WasmError::Trap("invalid branch label".to_owned()))?;
        labels.truncate(target_idx);
        self.unwind_to(label.stack_height, label.arity)?;
        *pc = label.target_pc;
        Ok(true)
    }

    fn unwind_to(&mut self, base_height: usize, arity: usize) -> Result<(), WasmError> {
        if self.stack.len() < base_height + arity {
            return Err(WasmError::Trap("stack underflow during branch".to_owned()));
        }
        let keep_start = self.stack.len() - arity;
        let preserved: Vec<Value> = self.stack.drain(keep_start..).collect();
        self.stack.truncate(base_height);
        self.stack.extend(preserved);
        Ok(())
    }

    #[inline]
    fn binop_i32<F: FnOnce(i32, i32) -> i32>(
        &mut self,
        pc: &mut usize,
        f: F,
    ) -> Result<(), WasmError> {
        let b = self.pop_i32()?;
        let a = self.pop_i32()?;
        self.push(Value::I32(f(a, b)))?;
        *pc += 1;
        Ok(())
    }

    #[inline]
    fn binop_i64<F: FnOnce(i64, i64) -> i64>(
        &mut self,
        pc: &mut usize,
        f: F,
    ) -> Result<(), WasmError> {
        let b = self.pop_i64()?;
        let a = self.pop_i64()?;
        self.push(Value::I64(f(a, b)))?;
        *pc += 1;
        Ok(())
    }

    #[inline]
    fn cmp_i64<F: FnOnce(i64, i64) -> bool>(
        &mut self,
        pc: &mut usize,
        f: F,
    ) -> Result<(), WasmError> {
        let b = self.pop_i64()?;
        let a = self.pop_i64()?;
        self.push(Value::I32(i32::from(f(a, b))))?;
        *pc += 1;
        Ok(())
    }

    fn invoke_import(
        &mut self,
        import_func_idx: usize,
        host: &mut HostContext<'_>,
    ) -> Result<(), WasmError> {
        let mut seen = 0usize;
        let mut target_imp = None;
        for imp in &self.module.imports {
            if matches!(imp.kind, ImportKind::Func(_)) {
                if seen == import_func_idx {
                    target_imp = Some(imp);
                    break;
                }
                seen += 1;
            }
        }
        let imp =
            target_imp.ok_or_else(|| WasmError::Trap("unknown imported function".to_owned()))?;
        let name = imp.name.as_str();

        match name {
            "proxy_get_header_map_value" => {
                let val_len_out = self.pop_i32()?;
                let val_ptr_out = self.pop_i32()?;
                let key_len = self.pop_i32()?;
                let key_ptr = self.pop_i32()?;
                let map_type = self.pop_i32()?;

                let key = self.mem_read_utf8(key_ptr, key_len)?;
                if !host.matches_phase(map_type) {
                    self.write_i32_le(val_ptr_out, 0)?;
                    self.write_i32_le(val_len_out, 0)?;
                    self.push(Value::I32(PROXY_STATUS_NOT_FOUND))?;
                    return Ok(());
                }

                let found = host
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(&key))
                    .map(|(_, v)| v.clone());

                if let Some(val) = found {
                    let bytes = val.as_bytes();
                    if bytes.is_empty() {
                        self.write_i32_le(val_ptr_out, 0)?;
                        self.write_i32_le(val_len_out, 0)?;
                    } else {
                        let guest_ptr = self.guest_alloc(bytes.len(), host)?;
                        let addr = usize::try_from(guest_ptr).map_err(|_| {
                            WasmError::Trap("negative pointer from guest allocator".to_owned())
                        })?;
                        self.mem_write(addr, bytes)?;
                        self.write_i32_le(val_ptr_out, guest_ptr)?;
                        self.write_i32_le(
                            val_len_out,
                            i32::try_from(bytes.len()).unwrap_or(i32::MAX),
                        )?;
                    }
                    self.push(Value::I32(PROXY_STATUS_OK))?;
                } else {
                    self.write_i32_le(val_ptr_out, 0)?;
                    self.write_i32_le(val_len_out, 0)?;
                    self.push(Value::I32(PROXY_STATUS_NOT_FOUND))?;
                }
            }
            "proxy_add_header_map_value" => {
                let val_len = self.pop_i32()?;
                let val_ptr = self.pop_i32()?;
                let key_len = self.pop_i32()?;
                let key_ptr = self.pop_i32()?;
                let map_type = self.pop_i32()?;

                let key = self.mem_read_utf8(key_ptr, key_len)?;
                let val = self.mem_read_utf8(val_ptr, val_len)?;
                let cur_bytes: usize = host
                    .headers
                    .iter()
                    .map(|(k, v)| k.len().saturating_add(v.len()))
                    .sum();
                if !host.matches_phase(map_type)
                    || !is_valid_header_token(&key)
                    || contains_crlf(&val)
                    || host.headers.len() >= MAX_WASM_HOST_HEADERS
                    || cur_bytes
                        .saturating_add(key.len())
                        .saturating_add(val.len())
                        > MAX_WASM_HOST_HEADER_BYTES
                {
                    self.push(Value::I32(PROXY_STATUS_BAD_ARGUMENT))?;
                    return Ok(());
                }
                host.headers.push((key, val));
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            "proxy_replace_header_map_value" => {
                let val_len = self.pop_i32()?;
                let val_ptr = self.pop_i32()?;
                let key_len = self.pop_i32()?;
                let key_ptr = self.pop_i32()?;
                let map_type = self.pop_i32()?;

                let key = self.mem_read_utf8(key_ptr, key_len)?;
                let val = self.mem_read_utf8(val_ptr, val_len)?;
                let (rem_count, rem_bytes) = host
                    .headers
                    .iter()
                    .filter(|(k, _)| !k.eq_ignore_ascii_case(&key))
                    .fold((0_usize, 0_usize), |(c, b), (k, v)| {
                        (
                            c.saturating_add(1),
                            b.saturating_add(k.len()).saturating_add(v.len()),
                        )
                    });
                if !host.matches_phase(map_type)
                    || !is_valid_header_token(&key)
                    || contains_crlf(&val)
                    || rem_count >= MAX_WASM_HOST_HEADERS
                    || rem_bytes
                        .saturating_add(key.len())
                        .saturating_add(val.len())
                        > MAX_WASM_HOST_HEADER_BYTES
                {
                    self.push(Value::I32(PROXY_STATUS_BAD_ARGUMENT))?;
                    return Ok(());
                }
                host.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
                host.headers.push((key, val));
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            "proxy_remove_header_map_value" => {
                let key_len = self.pop_i32()?;
                let key_ptr = self.pop_i32()?;
                let map_type = self.pop_i32()?;

                let key = self.mem_read_utf8(key_ptr, key_len)?;
                if !host.matches_phase(map_type) {
                    self.push(Value::I32(PROXY_STATUS_BAD_ARGUMENT))?;
                    return Ok(());
                }
                host.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            "proxy_get_header_map_pairs" => {
                let size_out = self.pop_i32()?;
                let data_out = self.pop_i32()?;
                let map_type = self.pop_i32()?;
                if !host.matches_phase(map_type) {
                    self.write_i32_le(data_out, 0)?;
                    self.write_i32_le(size_out, 0)?;
                    self.push(Value::I32(PROXY_STATUS_BAD_ARGUMENT))?;
                    return Ok(());
                }
                let encoded = encode_proxy_wasm_pairs(host.headers);
                let guest_ptr = self.guest_alloc(encoded.len(), host)?;
                let addr = usize::try_from(guest_ptr).map_err(|_| {
                    WasmError::Trap("negative pointer from guest allocator".to_owned())
                })?;
                self.mem_write(addr, &encoded)?;
                self.write_i32_le(data_out, guest_ptr)?;
                self.write_i32_le(size_out, i32::try_from(encoded.len()).unwrap_or(i32::MAX))?;
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            "proxy_get_buffer_bytes" => {
                let size_out = self.pop_i32()?;
                let data_out = self.pop_i32()?;
                let max_size = self.pop_i32()?;
                let start = self.pop_i32()?;
                let buffer_type = self.pop_i32()?;

                let src: &[u8] = match buffer_type {
                    BUFFER_PLUGIN_CONFIG | BUFFER_VM_CONFIG => host.config_json.as_bytes(),
                    _ => b"",
                };
                let start_idx = usize::try_from(start).unwrap_or(src.len()).min(src.len());
                let max_len = usize::try_from(max_size).unwrap_or(0);
                let end_idx = start_idx.saturating_add(max_len).min(src.len());
                let slice = src.get(start_idx..end_idx).unwrap_or(b"");
                if slice.is_empty() {
                    self.write_i32_le(data_out, 0)?;
                    self.write_i32_le(size_out, 0)?;
                } else {
                    let guest_ptr = self.guest_alloc(slice.len(), host)?;
                    let addr = usize::try_from(guest_ptr).map_err(|_| {
                        WasmError::Trap("negative pointer from guest allocator".to_owned())
                    })?;
                    self.mem_write(addr, slice)?;
                    self.write_i32_le(data_out, guest_ptr)?;
                    self.write_i32_le(size_out, i32::try_from(slice.len()).unwrap_or(i32::MAX))?;
                }
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            "proxy_send_local_response" => {
                let grpc_status = self.pop_i32()?;
                let headers_len = self.pop_i32()?;
                let headers_ptr = self.pop_i32()?;
                let body_len = self.pop_i32()?;
                let body_ptr = self.pop_i32()?;
                let detail_len = self.pop_i32()?;
                let detail_ptr = self.pop_i32()?;
                let status_code_raw = self.pop_i32()?;

                let Ok(status_u16) = u16::try_from(status_code_raw) else {
                    self.push(Value::I32(PROXY_STATUS_BAD_ARGUMENT))?;
                    return Ok(());
                };
                if !(100..=599).contains(&status_u16) {
                    self.push(Value::I32(PROXY_STATUS_BAD_ARGUMENT))?;
                    return Ok(());
                }

                let status_detail = if detail_len > 0 {
                    Some(self.mem_read_utf8(detail_ptr, detail_len)?)
                } else {
                    None
                };

                let body = if body_len > 0 {
                    let addr =
                        usize::try_from(body_ptr).map_err(|_| WasmError::MemoryOutOfBounds {
                            offset: 0,
                            len: body_len as usize,
                            mem_len: self.memory.len(),
                        })?;
                    self.mem_read(addr, body_len as usize)?.to_vec()
                } else {
                    Vec::new()
                };

                let resp_headers = if headers_len > 0 {
                    let addr =
                        usize::try_from(headers_ptr).map_err(|_| WasmError::MemoryOutOfBounds {
                            offset: 0,
                            len: headers_len as usize,
                            mem_len: self.memory.len(),
                        })?;
                    let raw_pairs = self.mem_read(addr, headers_len as usize)?;
                    decode_proxy_wasm_pairs(raw_pairs)
                } else {
                    Vec::new()
                };

                host.local_response = Some(WasmLocalResponse {
                    status_code: status_u16,
                    status_detail,
                    body,
                    headers: resp_headers,
                    grpc_status: (grpc_status >= 0).then_some(grpc_status),
                });
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            "proxy_log" => {
                let msg_len = self.pop_i32()?;
                let msg_ptr = self.pop_i32()?;
                let level_raw = self.pop_i32()?;
                let msg = if msg_len > 0 {
                    self.mem_read_utf8(msg_ptr, msg_len)?
                } else {
                    String::new()
                };
                if host.logs.len() < MAX_WASM_HOOK_LOGS {
                    let level = WasmLogLevel::from_i32(level_raw);
                    match level {
                        WasmLogLevel::Trace => tracing::trace!(target: "nginora::wasm", "{msg}"),
                        WasmLogLevel::Debug => tracing::debug!(target: "nginora::wasm", "{msg}"),
                        WasmLogLevel::Info => tracing::info!(target: "nginora::wasm", "{msg}"),
                        WasmLogLevel::Warn => tracing::warn!(target: "nginora::wasm", "{msg}"),
                        WasmLogLevel::Error | WasmLogLevel::Critical => {
                            tracing::error!(target: "nginora::wasm", "{msg}")
                        }
                    }
                    host.logs.push((level, msg));
                }
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            "proxy_set_effective_context" | "proxy_done" => {
                if name == "proxy_set_effective_context" {
                    let _ctx_id = self.pop_i32()?;
                }
                self.push(Value::I32(PROXY_STATUS_OK))?;
            }
            unknown => {
                // Consume expected params cleanly if unknown import; fail with explicit trap.
                let _ = PROXY_STATUS_INTERNAL_FAILURE;
                return Err(WasmError::Trap(format!(
                    "unsupported host import '{}.{}'",
                    imp.module, unknown
                )));
            }
        }
        Ok(())
    }
}

fn eval_const_expr(expr: &ConstExpr, globals: &[Value]) -> Result<Value, WasmError> {
    match expr {
        ConstExpr::I32(v) => Ok(Value::I32(*v)),
        ConstExpr::I64(v) => Ok(Value::I64(*v)),
        ConstExpr::F32(b) => Ok(Value::F32(*b)),
        ConstExpr::F64(b) => Ok(Value::F64(*b)),
        ConstExpr::GlobalGet(idx) => globals
            .get(*idx as usize)
            .copied()
            .ok_or_else(|| WasmError::InvalidModule("invalid global.get in init expr".to_owned())),
    }
}

fn is_valid_header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn contains_crlf(value: &str) -> bool {
    value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn encode_proxy_wasm_pairs(pairs: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(u32::try_from(pairs.len()).unwrap_or(0)).to_le_bytes());
    for (k, v) in pairs {
        out.extend_from_slice(&(u32::try_from(k.len()).unwrap_or(0)).to_le_bytes());
        out.extend_from_slice(&(u32::try_from(v.len()).unwrap_or(0)).to_le_bytes());
    }
    for (k, v) in pairs {
        out.extend_from_slice(k.as_bytes());
        out.push(0);
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out
}

fn decode_proxy_wasm_pairs(raw: &[u8]) -> Vec<(String, String)> {
    let Some(count_arr): Option<[u8; 4]> = raw.get(0..4).and_then(|s| s.try_into().ok()) else {
        return Vec::new();
    };
    let count = u32::from_le_bytes(count_arr) as usize;
    let mut pos = 4usize;
    let mut lengths = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let Some(k_arr): Option<[u8; 4]> = raw.get(pos..pos + 4).and_then(|s| s.try_into().ok())
        else {
            return Vec::new();
        };
        let Some(v_arr): Option<[u8; 4]> =
            raw.get(pos + 4..pos + 8).and_then(|s| s.try_into().ok())
        else {
            return Vec::new();
        };
        let k_len = u32::from_le_bytes(k_arr) as usize;
        let v_len = u32::from_le_bytes(v_arr) as usize;
        lengths.push((k_len, v_len));
        pos += 8;
    }
    let mut pairs = Vec::with_capacity(lengths.len());
    for (k_len, v_len) in lengths {
        let Some(k_bytes) = raw.get(pos..pos + k_len) else {
            break;
        };
        pos = pos + k_len + 1; // +1 NUL separator
        let Some(v_bytes) = raw.get(pos..pos + v_len) else {
            break;
        };
        pos = pos + v_len + 1;
        let key = String::from_utf8_lossy(k_bytes).into_owned();
        let val = String::from_utf8_lossy(v_bytes).into_owned();
        if is_valid_header_token(&key) && !contains_crlf(&val) {
            pairs.push((key, val));
        }
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lightweight deterministic WebAssembly 1.0 MVP binary builder for tests.
    struct WasmModuleBuilder {
        types: Vec<(Vec<u8>, Vec<u8>)>,
        imports: Vec<(String, String, u32)>,
        funcs: Vec<(u32, Vec<u8>)>,
        memory_pages: Option<(u32, Option<u32>)>,
        exports: Vec<(String, u8, u32)>,
        data: Vec<(u32, Vec<u8>)>,
    }

    impl WasmModuleBuilder {
        fn new() -> Self {
            Self {
                types: Vec::new(),
                imports: Vec::new(),
                funcs: Vec::new(),
                memory_pages: Some((1, Some(4))),
                exports: Vec::new(),
                data: Vec::new(),
            }
        }

        fn add_type(&mut self, params: &[u8], results: &[u8]) -> u32 {
            let idx = self.types.len() as u32;
            self.types.push((params.to_vec(), results.to_vec()));
            idx
        }

        fn add_import_func(&mut self, module: &str, name: &str, type_idx: u32) -> u32 {
            let fn_idx = self.imports.len() as u32;
            self.imports
                .push((module.to_owned(), name.to_owned(), type_idx));
            fn_idx
        }

        fn add_func(&mut self, type_idx: u32, body: Vec<u8>) -> u32 {
            let fn_idx = (self.imports.len() + self.funcs.len()) as u32;
            self.funcs.push((type_idx, body));
            fn_idx
        }

        fn add_export_func(&mut self, name: &str, func_idx: u32) {
            self.exports.push((name.to_owned(), 0x00, func_idx));
        }

        fn add_data(&mut self, offset: u32, bytes: &[u8]) {
            self.data.push((offset, bytes.to_vec()));
        }

        fn push_leb_u32(out: &mut Vec<u8>, mut val: u32) {
            loop {
                let mut byte = (val & 0x7f) as u8;
                val >>= 7;
                if val != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if val == 0 {
                    break;
                }
            }
        }

        fn push_leb_i32(out: &mut Vec<u8>, mut val: i32) {
            loop {
                let byte = (val & 0x7f) as u8;
                val >>= 7;
                let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
                out.push(if done { byte } else { byte | 0x80 });
                if done {
                    break;
                }
            }
        }

        fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
            out.push(id);
            Self::push_leb_u32(out, payload.len() as u32);
            out.extend_from_slice(payload);
        }

        fn build(&self) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&WASM_MAGIC);
            out.extend_from_slice(&WASM_VERSION);

            // 1: Type section
            if !self.types.is_empty() {
                let mut sec = Vec::new();
                Self::push_leb_u32(&mut sec, self.types.len() as u32);
                for (params, results) in &self.types {
                    sec.push(0x60);
                    Self::push_leb_u32(&mut sec, params.len() as u32);
                    sec.extend_from_slice(params);
                    Self::push_leb_u32(&mut sec, results.len() as u32);
                    sec.extend_from_slice(results);
                }
                Self::push_section(&mut out, 1, &sec);
            }

            // 2: Import section
            if !self.imports.is_empty() {
                let mut sec = Vec::new();
                Self::push_leb_u32(&mut sec, self.imports.len() as u32);
                for (m, n, t) in &self.imports {
                    Self::push_leb_u32(&mut sec, m.len() as u32);
                    sec.extend_from_slice(m.as_bytes());
                    Self::push_leb_u32(&mut sec, n.len() as u32);
                    sec.extend_from_slice(n.as_bytes());
                    sec.push(0x00);
                    Self::push_leb_u32(&mut sec, *t);
                }
                Self::push_section(&mut out, 2, &sec);
            }

            // 3: Function section
            if !self.funcs.is_empty() {
                let mut sec = Vec::new();
                Self::push_leb_u32(&mut sec, self.funcs.len() as u32);
                for (t, _) in &self.funcs {
                    Self::push_leb_u32(&mut sec, *t);
                }
                Self::push_section(&mut out, 3, &sec);
            }

            // 5: Memory section
            if let Some((init, max)) = self.memory_pages {
                let mut sec = Vec::new();
                sec.push(1);
                if let Some(m) = max {
                    sec.push(0x01);
                    Self::push_leb_u32(&mut sec, init);
                    Self::push_leb_u32(&mut sec, m);
                } else {
                    sec.push(0x00);
                    Self::push_leb_u32(&mut sec, init);
                }
                Self::push_section(&mut out, 5, &sec);
            }

            // 7: Export section
            if !self.exports.is_empty() {
                let mut sec = Vec::new();
                Self::push_leb_u32(&mut sec, self.exports.len() as u32);
                for (name, kind, idx) in &self.exports {
                    Self::push_leb_u32(&mut sec, name.len() as u32);
                    sec.extend_from_slice(name.as_bytes());
                    sec.push(*kind);
                    Self::push_leb_u32(&mut sec, *idx);
                }
                Self::push_section(&mut out, 7, &sec);
            }

            // 10: Code section
            if !self.funcs.is_empty() {
                let mut sec = Vec::new();
                Self::push_leb_u32(&mut sec, self.funcs.len() as u32);
                for (_, body) in &self.funcs {
                    Self::push_leb_u32(&mut sec, body.len() as u32);
                    sec.extend_from_slice(body);
                }
                Self::push_section(&mut out, 10, &sec);
            }

            // 11: Data section
            if !self.data.is_empty() {
                let mut sec = Vec::new();
                Self::push_leb_u32(&mut sec, self.data.len() as u32);
                for (offset, bytes) in &self.data {
                    sec.push(0); // mem 0
                    sec.push(0x41); // i32.const
                    Self::push_leb_i32(&mut sec, *offset as i32);
                    sec.push(0x0b); // end
                    Self::push_leb_u32(&mut sec, bytes.len() as u32);
                    sec.extend_from_slice(bytes);
                }
                Self::push_section(&mut out, 11, &sec);
            }

            out
        }
    }

    fn push_i32_const(code: &mut Vec<u8>, val: i32) {
        code.push(0x41);
        WasmModuleBuilder::push_leb_i32(code, val);
    }

    #[test]
    fn wasm_request_and_response_header_mutation_and_logging() -> Result<(), WasmError> {
        let mut b = WasmModuleBuilder::new();
        let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
        let t_alloc = b.add_type(&[0x7f], &[0x7f]);
        let t_get = b.add_type(&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]);
        let t_set = b.add_type(&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]);
        let t_rem = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
        let t_log = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);

        let fn_get = b.add_import_func("env", "proxy_get_header_map_value", t_get);
        let fn_add = b.add_import_func("env", "proxy_add_header_map_value", t_set);
        let fn_rep = b.add_import_func("env", "proxy_replace_header_map_value", t_set);
        let fn_rem = b.add_import_func("env", "proxy_remove_header_map_value", t_rem);
        let fn_log = b.add_import_func("env", "proxy_log", t_log);

        // Static strings in linear memory:
        // 0..7:   "x-input" (7)
        // 16..28: "x-wasm-added" (12)
        // 32..37: "x-old" (5)
        // 48..56: "x-secret" (8)
        // 64..73: "wasm-ok!" (8)
        // 80..91: "x-resp-hdr" (10)
        // 96..101: "hello" (5)
        // 112..120: "req-done" (8)
        b.add_data(0, b"x-input");
        b.add_data(16, b"x-wasm-added");
        b.add_data(32, b"x-old");
        b.add_data(48, b"x-secret");
        b.add_data(64, b"wasm-ok!");
        b.add_data(80, b"x-resp-hdr");
        b.add_data(96, b"hello");
        b.add_data(112, b"req-done");

        // Bump allocator returning offset 1024
        let mut alloc_body = vec![0u8]; // 0 locals
        push_i32_const(&mut alloc_body, 1024);
        alloc_body.push(0x0b);
        let fn_alloc = b.add_func(t_alloc, alloc_body);

        // Request hook:
        // 1. get "x-input" -> ptr@512, len@516
        // 2. add "x-wasm-added" = fetched value at ptr@512, len@516
        // 3. replace "x-old" = "wasm-ok!"
        // 4. remove "x-secret"
        // 5. log info "req-done"
        // 6. return Continue (0)
        let mut req_body = vec![0u8]; // 0 locals
        push_i32_const(&mut req_body, 0); // request headers
        push_i32_const(&mut req_body, 0);
        push_i32_const(&mut req_body, 7);
        push_i32_const(&mut req_body, 512);
        push_i32_const(&mut req_body, 516);
        req_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut req_body, fn_get);
        req_body.push(0x1a); // drop

        // add("x-wasm-added", *512, *516)
        push_i32_const(&mut req_body, 0);
        push_i32_const(&mut req_body, 16);
        push_i32_const(&mut req_body, 12);
        push_i32_const(&mut req_body, 512);
        req_body.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load
        push_i32_const(&mut req_body, 516);
        req_body.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load
        req_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut req_body, fn_add);
        req_body.push(0x1a);

        // replace("x-old", "wasm-ok!")
        push_i32_const(&mut req_body, 0);
        push_i32_const(&mut req_body, 32);
        push_i32_const(&mut req_body, 5);
        push_i32_const(&mut req_body, 64);
        push_i32_const(&mut req_body, 8);
        req_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut req_body, fn_rep);
        req_body.push(0x1a);

        // remove("x-secret")
        push_i32_const(&mut req_body, 0);
        push_i32_const(&mut req_body, 48);
        push_i32_const(&mut req_body, 8);
        req_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut req_body, fn_rem);
        req_body.push(0x1a);

        // proxy_log(Info=2, "req-done")
        push_i32_const(&mut req_body, 2);
        push_i32_const(&mut req_body, 112);
        push_i32_const(&mut req_body, 8);
        req_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut req_body, fn_log);
        req_body.push(0x1a);

        push_i32_const(&mut req_body, PROXY_WASM_ACTION_CONTINUE);
        req_body.push(0x0b);
        let fn_req = b.add_func(t_hook, req_body);

        // Response hook: add("x-resp-hdr", "hello")
        let mut resp_body = vec![0u8];
        push_i32_const(&mut resp_body, 2); // response headers
        push_i32_const(&mut resp_body, 80);
        push_i32_const(&mut resp_body, 10);
        push_i32_const(&mut resp_body, 96);
        push_i32_const(&mut resp_body, 5);
        resp_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut resp_body, fn_add);
        resp_body.push(0x1a);
        push_i32_const(&mut resp_body, PROXY_WASM_ACTION_CONTINUE);
        resp_body.push(0x0b);
        let fn_resp = b.add_func(t_hook, resp_body);

        b.add_export_func("proxy_on_memory_allocate", fn_alloc);
        b.add_export_func("proxy_on_http_request_headers", fn_req);
        b.add_export_func("proxy_on_http_response_headers", fn_resp);

        let plugin = WasmFilterPlugin::from_bytes(&b.build(), None)?;
        let mut req_headers = vec![
            ("X-Input".to_owned(), "from-client".to_owned()),
            ("X-Old".to_owned(), "stale".to_owned()),
            ("X-Secret".to_owned(), "leak-me".to_owned()),
        ];
        let req_exec = plugin.run_request_headers(&mut req_headers)?;
        assert_eq!(req_exec.outcome, WasmFilterOutcome::Continue);
        assert!(req_exec.fuel_consumed > 0);
        assert_eq!(
            req_exec.logs,
            vec![(WasmLogLevel::Info, "req-done".to_owned())]
        );
        assert!(
            req_headers
                .iter()
                .any(|(k, v)| k == "x-wasm-added" && v == "from-client")
        );
        assert!(
            req_headers
                .iter()
                .any(|(k, v)| k == "x-old" && v == "wasm-ok!")
        );
        assert!(
            !req_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-secret"))
        );

        let mut resp_headers = vec![("Content-Type".to_owned(), "text/plain".to_owned())];
        let resp_exec = plugin.run_response_headers(&mut resp_headers)?;
        assert_eq!(resp_exec.outcome, WasmFilterOutcome::Continue);
        assert!(
            resp_headers
                .iter()
                .any(|(k, v)| k == "x-resp-hdr" && v == "hello")
        );
        Ok(())
    }

    #[test]
    fn wasm_local_response_403_short_circuit() -> Result<(), WasmError> {
        let mut b = WasmModuleBuilder::new();
        let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
        let t_local = b.add_type(&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]);
        let fn_local = b.add_import_func("env", "proxy_send_local_response", t_local);
        b.add_data(0, b"Forbidden");
        b.add_data(32, b"blocked by wasm");

        let mut body = vec![0u8];
        push_i32_const(&mut body, 403);
        push_i32_const(&mut body, 0);
        push_i32_const(&mut body, 9);
        push_i32_const(&mut body, 32);
        push_i32_const(&mut body, 15);
        push_i32_const(&mut body, 0);
        push_i32_const(&mut body, 0);
        push_i32_const(&mut body, -1);
        body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut body, fn_local);
        body.push(0x1a);
        push_i32_const(&mut body, PROXY_WASM_ACTION_PAUSE);
        body.push(0x0b);
        let fn_req = b.add_func(t_hook, body);
        b.add_export_func("proxy_on_http_request_headers", fn_req);

        let plugin = WasmFilterPlugin::from_bytes(&b.build(), None)?;
        let mut headers = Vec::new();
        let exec = plugin.run_request_headers(&mut headers)?;
        assert_eq!(
            exec.outcome,
            WasmFilterOutcome::LocalResponse(WasmLocalResponse {
                status_code: 403,
                status_detail: Some("Forbidden".to_owned()),
                body: b"blocked by wasm".to_vec(),
                headers: Vec::new(),
                grpc_status: None,
            })
        );
        Ok(())
    }

    #[test]
    fn wasm_rejects_invalid_modules_and_memory_cap_overrun() {
        assert!(matches!(
            WasmFilterPlugin::from_bytes(b"not-wasm", None),
            Err(WasmError::InvalidModule(_))
        ));
        assert!(matches!(
            WasmFilterPlugin::from_bytes(&[0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00], None),
            Err(WasmError::InvalidModule(_))
        ));

        // Initial memory > MAX_WASM_MEMORY_PAGES (17 > 16) rejected at compile time.
        let mut b = WasmModuleBuilder::new();
        b.memory_pages = Some((17, Some(32)));
        assert!(matches!(
            WasmFilterPlugin::from_bytes(&b.build(), None),
            Err(WasmError::InvalidModule(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn wasm_file_loader_rejects_fifo_without_blocking() -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;
        let dir = std::env::temp_dir().join(format!(
            "nginora-wasm-fifo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)?;
        let fifo = dir.join("module.wasm");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))?;
        let started = std::time::Instant::now();
        assert!(WasmFilterPlugin::from_file_blocking(&fifo, None).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn wasm_traps_on_out_of_bounds_memory_and_enforces_memory_grow_cap() -> Result<(), WasmError> {
        let mut b = WasmModuleBuilder::new();
        let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
        // Try reading at byte offset 131_072 (past 1 initial page = 65_536 bytes).
        let mut body = vec![0u8];
        push_i32_const(&mut body, 131_072);
        body.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load
        body.push(0x0b);
        let fn_req = b.add_func(t_hook, body);
        b.add_export_func("proxy_on_http_request_headers", fn_req);

        let plugin = WasmFilterPlugin::from_bytes(&b.build(), None)?;
        let mut headers = Vec::new();
        assert!(matches!(
            plugin.run_request_headers(&mut headers),
            Err(WasmError::MemoryOutOfBounds { .. })
        ));

        // Also test memory.grow past max pages returns -1 without panicking.
        let mut b2 = WasmModuleBuilder::new();
        let t_hook2 = b2.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
        let mut body2 = vec![0u8];
        push_i32_const(&mut body2, 32); // request +32 pages (exceeds cap)
        body2.extend_from_slice(&[0x40, 0x00]); // memory.grow
        body2.push(0x0b);
        let fn_req2 = b2.add_func(t_hook2, body2);
        b2.add_export_func("proxy_on_http_request_headers", fn_req2);
        let plugin2 = WasmFilterPlugin::from_bytes(&b2.build(), None)?;
        let exec = plugin2.run_request_headers(&mut headers)?;
        assert_eq!(exec.outcome, WasmFilterOutcome::Continue);
        Ok(())
    }

    #[test]
    fn wasm_enforces_deterministic_instruction_fuel_limit() -> Result<(), WasmError> {
        let mut b = WasmModuleBuilder::new();
        let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
        // Infinite loop: (loop (br 0))
        let mut body = vec![0u8];
        body.extend_from_slice(&[0x03, 0x40]); // loop empty
        body.extend_from_slice(&[0x0c, 0x00]); // br 0
        body.push(0x0b); // end loop
        push_i32_const(&mut body, 0);
        body.push(0x0b);
        let fn_req = b.add_func(t_hook, body);
        b.add_export_func("proxy_on_http_request_headers", fn_req);

        let plugin = WasmFilterPlugin::from_bytes(&b.build(), None)?;
        let mut headers = Vec::new();
        assert!(matches!(
            plugin.run_request_headers(&mut headers),
            Err(WasmError::OutOfFuel {
                limit: DEFAULT_WASM_FUEL_LIMIT
            })
        ));
        Ok(())
    }

    #[test]
    fn wasm_reads_plugin_configuration_and_branches_with_if_else() -> Result<(), WasmError> {
        let mut b = WasmModuleBuilder::new();
        let t_hook = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);
        let t_cfg = b.add_type(&[0x7f, 0x7f], &[0x7f]);
        let t_alloc = b.add_type(&[0x7f], &[0x7f]);
        let t_buf = b.add_type(&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]);
        let t_log = b.add_type(&[0x7f, 0x7f, 0x7f], &[0x7f]);

        let fn_buf = b.add_import_func("env", "proxy_get_buffer_bytes", t_buf);
        let fn_log = b.add_import_func("env", "proxy_log", t_log);
        b.add_data(0, b"no-cfg");

        let mut alloc_body = vec![0u8];
        push_i32_const(&mut alloc_body, 1024);
        alloc_body.push(0x0b);
        let fn_alloc = b.add_func(t_alloc, alloc_body);

        // proxy_on_configure(root_ctx, cfg_size) -> reads PluginConfiguration (6) into *512/*516 and returns 1
        let mut cfg_body = vec![0u8];
        push_i32_const(&mut cfg_body, BUFFER_PLUGIN_CONFIG);
        push_i32_const(&mut cfg_body, 0);
        push_i32_const(&mut cfg_body, 256);
        push_i32_const(&mut cfg_body, 512);
        push_i32_const(&mut cfg_body, 516);
        cfg_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut cfg_body, fn_buf);
        cfg_body.push(0x1a);
        push_i32_const(&mut cfg_body, 1);
        cfg_body.push(0x0b);
        let fn_cfg = b.add_func(t_cfg, cfg_body);

        // proxy_on_http_request_headers: if *516 > 0 { proxy_log(Info, *512, *516) } else { proxy_log(Warn, "no-cfg", 6) }
        let mut req_body = vec![0u8];
        push_i32_const(&mut req_body, 516);
        req_body.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load len
        req_body.extend_from_slice(&[0x04, 0x40]); // if empty
        push_i32_const(&mut req_body, 2);
        push_i32_const(&mut req_body, 512);
        req_body.extend_from_slice(&[0x28, 0x02, 0x00]);
        push_i32_const(&mut req_body, 516);
        req_body.extend_from_slice(&[0x28, 0x02, 0x00]);
        req_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut req_body, fn_log);
        req_body.push(0x1a);
        req_body.push(0x05); // else
        push_i32_const(&mut req_body, 3);
        push_i32_const(&mut req_body, 0);
        push_i32_const(&mut req_body, 6);
        req_body.push(0x10);
        WasmModuleBuilder::push_leb_u32(&mut req_body, fn_log);
        req_body.push(0x1a);
        req_body.push(0x0b); // end if
        push_i32_const(&mut req_body, PROXY_WASM_ACTION_CONTINUE);
        req_body.push(0x0b);
        let fn_req = b.add_func(t_hook, req_body);

        b.add_export_func("proxy_on_memory_allocate", fn_alloc);
        b.add_export_func("proxy_on_configure", fn_cfg);
        b.add_export_func("proxy_on_http_request_headers", fn_req);

        let plugin =
            WasmFilterPlugin::from_bytes(&b.build(), Some(r#"{"mode":"strict"}"#.to_owned()))?;
        let mut headers = Vec::new();
        let exec = plugin.run_request_headers(&mut headers)?;
        assert_eq!(exec.outcome, WasmFilterOutcome::Continue);
        assert_eq!(
            exec.logs,
            vec![(WasmLogLevel::Info, r#"{"mode":"strict"}"#.to_owned())]
        );
        Ok(())
    }
}
