#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Pure-Rust async FastCGI v1.0 framing client over TCP and Unix Domain Sockets with cross-thread
//! keepalive connection pooling (`fastcgi_pass` for PHP-FPM / WordPress / Laravel).
//!
//! Layer 2 crate: depends only on `nginora-config` (never on sibling Layer-2 crates).

pub mod client;
pub mod error;
pub mod params;
pub mod pool;
pub mod protocol;
pub mod response;
pub mod transport;

pub use client::{
    AsyncReadBody, DEFAULT_MAX_BUFFERED_BODY_BYTES, FastCgiBodyStream, FastCgiClient,
    FastCgiRequestOptions, FastCgiResponseStream,
};
pub use error::FastCgiError;
pub use nginora_config::FastCgiConfig;
pub use params::{
    CompiledFastCgiConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT, DEFAULT_SEND_TIMEOUT,
    FastCgiRequestMeta, SplitPathInfo, http_header_to_cgi_name,
};
pub use pool::{
    DEFAULT_MAX_ACTIVE_PER_ENDPOINT, FailoverDecision, FastCgiNextUpstreamPolicy, FastCgiPool,
    FastCgiPoolConfig, FastCgiPoolStats, PooledConnection,
};
pub use protocol::{
    BeginRequestBody, DEFAULT_REQUEST_ID, EndRequestBody, FCGI_HEADER_LEN, FCGI_KEEP_CONN,
    FCGI_MAX_CONTENT_LEN, FCGI_VERSION_1, ProtocolStatus, Record, RecordHeader, RecordType, Role,
    decode_name_value_pairs, encode_name_value, read_record, write_begin_request,
    write_empty_record, write_empty_record_async, write_params_records, write_record,
    write_stream_records, write_stream_records_async,
};
pub use response::{
    AccelBuffering, AccelExpires, CgiHeaderParser, DEFAULT_MAX_HEADER_BYTES, FastCgiResponse,
    FastCgiResponseHead, FastCgiResponseHeaders, HeaderParseStep, parse_cgi_headers,
};
pub use transport::{FastCgiEndpoint, FastCgiReadHalf, FastCgiStream, FastCgiWriteHalf};
