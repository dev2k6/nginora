//! High-level async FastCGI client with buffered and incremental streaming response modes.

use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::error::FastCgiError;
use crate::params::{
    CompiledFastCgiConfig, DEFAULT_CONNECT_TIMEOUT, DEFAULT_READ_TIMEOUT, DEFAULT_SEND_TIMEOUT,
    FastCgiRequestMeta,
};
use crate::pool::{FailoverDecision, FastCgiNextUpstreamPolicy, FastCgiPool, PooledConnection};
use crate::protocol::{
    DEFAULT_REQUEST_ID, EndRequestBody, FCGI_MAX_CONTENT_LEN, ProtocolStatus, RecordType, Role,
    read_record, write_begin_request, write_empty_record, write_empty_record_async,
    write_params_records, write_stream_records_async,
};
use crate::response::{
    AccelBuffering, AccelExpires, CgiHeaderParser, DEFAULT_MAX_HEADER_BYTES, FastCgiResponse,
    FastCgiResponseHeaders, HeaderParseStep,
};
use crate::transport::{FastCgiEndpoint, FastCgiReadHalf, FastCgiStream, FastCgiWriteHalf};

/// Cap on captured `FCGI_STDERR` bytes per request (`64 KiB`) to bound memory under noisy backends.
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// Default cap on buffered `FCGI_STDOUT` response body bytes (`64 MiB`) in buffered execution
/// methods (`execute_with_params`, `execute_next_upstream`).
pub const DEFAULT_MAX_BUFFERED_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Per-request execution options for low-level [`FastCgiClient::execute_with_params`] calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastCgiRequestOptions {
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Send timeout (`fastcgi_send_timeout`).
    pub send_timeout: Duration,
    /// Read timeout (`fastcgi_read_timeout`).
    pub read_timeout: Duration,
    /// Enable `FCGI_KEEP_CONN` and return healthy connections to [`FastCgiPool`].
    pub keep_conn: bool,
    /// Maximum CGI response header size in bytes.
    pub max_header_bytes: usize,
    /// Maximum buffered `FCGI_STDOUT` response body bytes for buffered `execute_*` helpers.
    pub max_buffered_body_bytes: usize,
}

impl Default for FastCgiRequestOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            send_timeout: DEFAULT_SEND_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            keep_conn: false,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_buffered_body_bytes: DEFAULT_MAX_BUFFERED_BODY_BYTES,
        }
    }
}

impl From<&CompiledFastCgiConfig> for FastCgiRequestOptions {
    fn from(cfg: &CompiledFastCgiConfig) -> Self {
        Self {
            connect_timeout: cfg.connect_timeout,
            send_timeout: cfg.send_timeout,
            read_timeout: cfg.read_timeout,
            keep_conn: cfg.keep_conn,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_buffered_body_bytes: DEFAULT_MAX_BUFFERED_BODY_BYTES,
        }
    }
}

/// Async source of `FCGI_STDIN` request body chunks for [`FastCgiClient::execute_streaming_body`]
/// (never requiring an entire large upload to be buffered in RAM).
pub trait FastCgiBodyStream: Send + Unpin + 'static {
    /// Polls for the next chunk of request body bytes.
    ///
    /// - `Poll::Ready(Some(Ok(chunk)))`: next body slice (automatically split into `<= 65,535`-byte
    ///   `FCGI_STDIN` records; empty `Bytes` chunks are skipped).
    /// - `Poll::Ready(Some(Err(err)))`: upstream/downstream read error aborting the request.
    /// - `Poll::Ready(None)`: end of request body (`FCGI_STDIN` EOF record will be written).
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, FastCgiError>>>;
}

impl FastCgiBodyStream for tokio::sync::mpsc::Receiver<Result<Bytes, FastCgiError>> {
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, FastCgiError>>> {
        self.get_mut().poll_recv(cx)
    }
}

impl FastCgiBodyStream for tokio::sync::mpsc::Receiver<Bytes> {
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, FastCgiError>>> {
        self.get_mut().poll_recv(cx).map(|opt| opt.map(Ok))
    }
}

impl FastCgiBodyStream for Bytes {
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, FastCgiError>>> {
        let me = self.get_mut();
        if me.is_empty() {
            Poll::Ready(None)
        } else {
            Poll::Ready(Some(Ok(std::mem::take(me))))
        }
    }
}

/// Adapts any [`AsyncRead`] into a bounded-memory [`FastCgiBodyStream`] yielding `<= 65,535`-byte
/// chunks.
#[derive(Debug)]
pub struct AsyncReadBody<R> {
    reader: R,
    buf: Vec<u8>,
}

impl<R> AsyncReadBody<R> {
    /// Wraps `reader` with a single reusable `65,535`-byte read buffer.
    #[must_use]
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            buf: vec![0u8; FCGI_MAX_CONTENT_LEN],
        }
    }
}

impl<R> FastCgiBodyStream for AsyncReadBody<R>
where
    R: AsyncRead + Send + Unpin + 'static,
{
    fn poll_next_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, FastCgiError>>> {
        let me = self.get_mut();
        let mut read_buf = ReadBuf::new(&mut me.buf);
        match Pin::new(&mut me.reader).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Bytes::copy_from_slice(filled))))
                }
            }
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(FastCgiError::Io(err)))),
        }
    }
}

async fn poll_body_chunk<B: FastCgiBodyStream>(
    body: &mut B,
) -> Option<Result<Bytes, FastCgiError>> {
    std::future::poll_fn(|cx| Pin::new(&mut *body).poll_next_chunk(cx)).await
}

/// Pure-Rust async FastCGI client backed by a shared cross-thread [`FastCgiPool`].
#[derive(Debug, Clone, Default)]
pub struct FastCgiClient {
    pool: FastCgiPool,
}

impl FastCgiClient {
    /// Creates a new [`FastCgiClient`] using the given shared [`FastCgiPool`].
    #[must_use]
    pub const fn new(pool: FastCgiPool) -> Self {
        Self { pool }
    }

    /// Returns a reference to the underlying cross-thread keepalive pool.
    #[must_use]
    pub const fn pool(&self) -> &FastCgiPool {
        &self.pool
    }

    /// Executes a FastCGI request using a [`CompiledFastCgiConfig`] and [`FastCgiRequestMeta`],
    /// returning the full buffered [`FastCgiResponse`].
    pub async fn execute(
        &self,
        config: &CompiledFastCgiConfig,
        meta: &FastCgiRequestMeta,
        extra_vars: Option<&HashMap<String, String>>,
        body: &[u8],
    ) -> Result<FastCgiResponse, FastCgiError> {
        let params = config.try_build_params(meta, extra_vars)?;
        let options = FastCgiRequestOptions::from(config);
        self.execute_with_params(&config.endpoint, &params, body, options)
            .await
    }

    /// Executes a FastCGI request with pre-built CGI parameters, returning a buffered
    /// [`FastCgiResponse`].
    pub async fn execute_with_params(
        &self,
        endpoint: &FastCgiEndpoint,
        params: &[(String, String)],
        body: &[u8],
        options: FastCgiRequestOptions,
    ) -> Result<FastCgiResponse, FastCgiError> {
        let stream = self
            .execute_streaming_with_params(endpoint, params, body, options)
            .await?;

        collect_bounded_response(stream, options.max_buffered_body_bytes).await
    }

    /// Executes a FastCGI request and returns a [`FastCgiResponseStream`] as soon as the CGI
    /// response headers are parsed, allowing incremental streaming of `FCGI_STDOUT` chunks without
    /// buffering the entire response body in RAM.
    pub async fn execute_streaming(
        &self,
        config: &CompiledFastCgiConfig,
        meta: &FastCgiRequestMeta,
        extra_vars: Option<&HashMap<String, String>>,
        body: &[u8],
    ) -> Result<FastCgiResponseStream, FastCgiError> {
        let params = config.try_build_params(meta, extra_vars)?;
        let options = FastCgiRequestOptions::from(config);
        self.execute_streaming_with_params(&config.endpoint, &params, body, options)
            .await
    }

    /// Executes a FastCGI request by progressively streaming `FCGI_STDIN` records in
    /// `<= 65,535`-byte chunks from an async [`FastCgiBodyStream`] (e.g. `mpsc::Receiver` or
    /// [`AsyncReadBody`]) while concurrently reading response headers and yielding `FCGI_STDOUT`
    /// chunks as soon as headers are parsed.
    pub async fn execute_streaming_body<B>(
        &self,
        config: &CompiledFastCgiConfig,
        meta: &FastCgiRequestMeta,
        extra_vars: Option<&HashMap<String, String>>,
        body: B,
    ) -> Result<FastCgiResponseStream, FastCgiError>
    where
        B: FastCgiBodyStream,
    {
        let params = config.try_build_params(meta, extra_vars)?;
        let options = FastCgiRequestOptions::from(config);
        self.execute_streaming_body_with_params(&config.endpoint, &params, body, options)
            .await
    }

    /// Low-level streaming execution from an async [`FastCgiBodyStream`] with explicit parameters
    /// and timeouts.
    ///
    /// Never buffers the full upload in RAM: `FCGI_STDIN` chunks are framed and written
    /// concurrently while `FCGI_STDOUT` headers and body chunks are read. If a reused keepalive
    /// socket fails while sending `FCGI_BEGIN_REQUEST`/`FCGI_PARAMS` before any chunk is pulled
    /// from `body`, transparently retries once on a fresh connection.
    pub async fn execute_streaming_body_with_params<B>(
        &self,
        endpoint: &FastCgiEndpoint,
        params: &[(String, String)],
        body: B,
        options: FastCgiRequestOptions,
    ) -> Result<FastCgiResponseStream, FastCgiError>
    where
        B: FastCgiBodyStream,
    {
        validate_request_content_length(params, None)?;
        let request_head =
            encode_request_head(DEFAULT_REQUEST_ID, params, false, options.keep_conn)?;

        let mut allow_reuse = options.keep_conn;
        for attempt in 0..2u8 {
            let mut conn = self
                .pool
                .acquire(endpoint, options.connect_timeout, allow_reuse)
                .await?;
            let was_reused = conn.is_reused();

            match write_head_and_check_reused(
                conn.stream_mut()?,
                &request_head,
                options.send_timeout,
            )
            .await
            {
                Ok(()) => {
                    return start_streaming_body_on_conn(
                        conn,
                        body,
                        DEFAULT_REQUEST_ID,
                        request_content_length(params)?,
                        options,
                    )
                    .await;
                }
                Err(err) if was_reused && attempt == 0 => {
                    conn.release(false).await;
                    allow_reuse = false;
                    let _ = err;
                    continue;
                }
                Err(err) => {
                    conn.release(false).await;
                    return Err(err);
                }
            }
        }

        Err(FastCgiError::Protocol(
            "FastCGI request retry loop exhausted unexpectedly".to_owned(),
        ))
    }

    /// Executes a streaming-body FastCGI request across multiple `endpoints`, applying
    /// `fastcgi_next_upstream` connect-phase failover before consuming chunks from `body`.
    pub async fn execute_streaming_body_next_upstream<B>(
        &self,
        endpoints: &[FastCgiEndpoint],
        params: &[(String, String)],
        body: B,
        options: FastCgiRequestOptions,
        policy: FastCgiNextUpstreamPolicy,
    ) -> Result<FastCgiResponseStream, FastCgiError>
    where
        B: FastCgiBodyStream,
    {
        validate_request_content_length(params, None)?;
        let request_head =
            encode_request_head(DEFAULT_REQUEST_ID, params, false, options.keep_conn)?;
        let attempt_limit = if policy.disabled {
            1
        } else if policy.max_tries == 0 {
            endpoints.len()
        } else {
            policy.max_tries.min(endpoints.len())
        };
        if endpoints.is_empty() {
            return Err(FastCgiError::InvalidEndpoint(
                "no FastCGI endpoints provided".to_owned(),
            ));
        }

        let started = std::time::Instant::now();
        let mut last_err: Option<FastCgiError> = None;

        for (idx, endpoint) in endpoints.iter().take(attempt_limit).enumerate() {
            if idx > 0
                && policy
                    .timeout
                    .is_some_and(|t| !t.is_zero() && started.elapsed() >= t)
            {
                break;
            }
            let has_more = idx + 1 < attempt_limit
                && !policy
                    .timeout
                    .is_some_and(|t| !t.is_zero() && started.elapsed() >= t);

            let mut allow_reuse = options.keep_conn;
            let mut head_sent_conn: Option<PooledConnection> = None;
            let mut ep_err: Option<FastCgiError> = None;

            for retry in 0..2u8 {
                let mut conn = match self
                    .pool
                    .acquire(endpoint, options.connect_timeout, allow_reuse)
                    .await
                {
                    Ok(c) => c,
                    Err(err) => {
                        ep_err = Some(err);
                        break;
                    }
                };
                let was_reused = conn.is_reused();
                match write_head_and_check_reused(
                    conn.stream_mut()?,
                    &request_head,
                    options.send_timeout,
                )
                .await
                {
                    Ok(()) => {
                        head_sent_conn = Some(conn);
                        break;
                    }
                    Err(err) if was_reused && retry == 0 => {
                        conn.release(false).await;
                        allow_reuse = false;
                        let _ = err;
                        continue;
                    }
                    Err(err) => {
                        conn.release(false).await;
                        ep_err = Some(err);
                        break;
                    }
                }
            }

            if let Some(conn) = head_sent_conn {
                return start_streaming_body_on_conn(
                    conn,
                    body,
                    DEFAULT_REQUEST_ID,
                    request_content_length(params)?,
                    options,
                )
                .await;
            }

            if let Some(err) = ep_err {
                if has_more && policy.should_retry_error(&err) {
                    last_err = Some(err);
                    continue;
                }
                return Err(err);
            }
        }

        Err(last_err.unwrap_or_else(|| {
            FastCgiError::InvalidEndpoint("no FastCGI endpoints available".to_owned())
        }))
    }

    /// Executes a FastCGI request across multiple `endpoints`, retrying according to `policy`
    /// (`fastcgi_next_upstream`) on connect, protocol, timeout, invalid-header, or 5xx errors
    /// occurring before response body streaming begins.
    pub async fn execute_streaming_next_upstream(
        &self,
        endpoints: &[FastCgiEndpoint],
        params: &[(String, String)],
        body: &[u8],
        options: FastCgiRequestOptions,
        policy: FastCgiNextUpstreamPolicy,
    ) -> Result<FastCgiResponseStream, FastCgiError> {
        self.pool
            .execute_next_upstream(endpoints, policy, |pool, ep, _idx| {
                let client = FastCgiClient::new(pool);
                async move {
                    let stream = client
                        .execute_streaming_with_params(&ep, params, body, options)
                        .await?;
                    let status = stream.head().status;
                    if policy.should_retry_status(status) {
                        Ok(FailoverDecision::RetryableStatus {
                            status,
                            value: stream,
                        })
                    } else {
                        Ok(FailoverDecision::Success(stream))
                    }
                }
            })
            .await
    }

    /// Executes a buffered FastCGI request across multiple `endpoints` with
    /// `fastcgi_next_upstream` failover before body streaming begins.
    pub async fn execute_next_upstream(
        &self,
        endpoints: &[FastCgiEndpoint],
        params: &[(String, String)],
        body: &[u8],
        options: FastCgiRequestOptions,
        policy: FastCgiNextUpstreamPolicy,
    ) -> Result<FastCgiResponse, FastCgiError> {
        let stream = self
            .execute_streaming_next_upstream(endpoints, params, body, options, policy)
            .await?;

        collect_bounded_response(stream, options.max_buffered_body_bytes).await
    }

    /// Low-level streaming execution with explicit parameters and timeouts.
    ///
    /// Streams `FCGI_STDIN` directly in `<= 65,535`-byte records without double-buffering `body`
    /// into a second contiguous allocation (`NGN-SEC-068`). If a reused keepalive socket fails
    /// while sending the request or before the first response record arrives (e.g., backend closed
    /// an idle socket concurrently), transparently retries once on a fresh connection.
    pub async fn execute_streaming_with_params(
        &self,
        endpoint: &FastCgiEndpoint,
        params: &[(String, String)],
        body: &[u8],
        options: FastCgiRequestOptions,
    ) -> Result<FastCgiResponseStream, FastCgiError> {
        validate_request_content_length(params, Some(body.len() as u64))?;
        let request_head = encode_request_head(
            DEFAULT_REQUEST_ID,
            params,
            body.is_empty(),
            options.keep_conn,
        )?;

        let mut allow_reuse = options.keep_conn;
        for attempt in 0..2u8 {
            let mut conn = self
                .pool
                .acquire(endpoint, options.connect_timeout, allow_reuse)
                .await?;
            let was_reused = conn.is_reused();

            match start_exchange(
                conn.stream_mut()?,
                &request_head,
                body,
                DEFAULT_REQUEST_ID,
                options,
            )
            .await
            {
                Ok(ExchangeStart {
                    head,
                    pending_body,
                    stderr,
                    end_request,
                }) => {
                    let mut response_stream = FastCgiResponseStream {
                        conn: Some(conn),
                        split_read: None,
                        write_half: None,
                        stdin_task: None,
                        stdin_broken_pipe: false,
                        request_id: DEFAULT_REQUEST_ID,
                        read_timeout: options.read_timeout,
                        keep_conn: options.keep_conn,
                        expected_content_length: response_content_length(&head),
                        body_bytes_seen: 0,
                        head,
                        pending_body: if pending_body.is_empty() {
                            None
                        } else {
                            Some(pending_body)
                        },
                        stderr,
                        end_request,
                        finished: false,
                    };

                    // If `FCGI_END_REQUEST` already arrived before or alongside header parsing,
                    // finalize the connection return right away (pending_body will still drain).
                    if response_stream.end_request.is_some() {
                        response_stream.release_conn_if_complete().await;
                    }
                    return Ok(response_stream);
                }
                Err(StartFailure::RetryableBeforeResponse(err)) if was_reused && attempt == 0 => {
                    // Drop the stale keepalive connection and retry once on a fresh socket.
                    conn.release(false).await;
                    allow_reuse = false;
                    let _ = err;
                    continue;
                }
                Err(StartFailure::RetryableBeforeResponse(err) | StartFailure::Fatal(err)) => {
                    conn.release(false).await;
                    return Err(err);
                }
            }
        }

        Err(FastCgiError::Protocol(
            "FastCGI request retry loop exhausted unexpectedly".to_owned(),
        ))
    }
}

/// Drop guard ensuring any background `FCGI_STDIN` streaming task is aborted if
/// [`FastCgiResponseStream`] is cancelled or dropped early.
#[derive(Debug)]
struct StdinTaskGuard(Option<JoinHandle<StdinOutcome>>);

impl StdinTaskGuard {
    fn join_mut(&mut self) -> Option<&mut JoinHandle<StdinOutcome>> {
        self.0.as_mut()
    }
}

impl Drop for StdinTaskGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

#[derive(Debug)]
struct StdinOutcome {
    write_half: Option<FastCgiWriteHalf>,
    error: Option<FastCgiError>,
    broken_pipe_after_head: bool,
}

/// Incremental FastCGI response stream.
///
/// Call [`Self::head`] immediately for HTTP status and headers, then pull body chunks via
/// [`Self::next_body_chunk`] until `Ok(None)`. When `FCGI_END_REQUEST` (`RequestComplete`) is
/// consumed and `keep_conn` was enabled, the underlying socket is returned to [`FastCgiPool`].
#[derive(Debug)]
pub struct FastCgiResponseStream {
    conn: Option<PooledConnection>,
    split_read: Option<FastCgiReadHalf>,
    write_half: Option<FastCgiWriteHalf>,
    stdin_task: Option<StdinTaskGuard>,
    stdin_broken_pipe: bool,
    request_id: u16,
    read_timeout: Duration,
    keep_conn: bool,
    head: FastCgiResponseHeaders,
    expected_content_length: Option<u64>,
    body_bytes_seen: u64,
    pending_body: Option<Bytes>,
    stderr: BytesMut,
    end_request: Option<EndRequestBody>,
    finished: bool,
}

impl FastCgiResponseStream {
    /// Returns the parsed HTTP status code, upstream control directives, and response headers.
    #[must_use]
    pub const fn head(&self) -> &FastCgiResponseHeaders {
        &self.head
    }

    /// Returns the parsed [`FastCgiResponseHeaders`] (alias for [`Self::head`]).
    #[must_use]
    pub const fn headers(&self) -> &FastCgiResponseHeaders {
        &self.head
    }

    /// Returns the parsed HTTP status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.head.status
    }

    /// Returns any parsed `X-Accel-Redirect` internal redirect target.
    #[must_use]
    pub fn x_accel_redirect(&self) -> Option<&str> {
        self.head.x_accel_redirect.as_deref()
    }

    /// Returns any parsed `X-Accel-Buffering` control value (`yes` / `no`).
    #[must_use]
    pub const fn x_accel_buffering(&self) -> Option<AccelBuffering> {
        self.head.x_accel_buffering
    }

    /// Returns any parsed `X-Accel-Expires` cache directive.
    #[must_use]
    pub const fn x_accel_expires(&self) -> Option<AccelExpires> {
        self.head.x_accel_expires
    }

    /// Returns any accumulated `FCGI_STDERR` bytes emitted so far by the FastCGI backend.
    #[must_use]
    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    /// Returns the `app_status` from `FCGI_END_REQUEST` once the stream has completed.
    #[must_use]
    pub fn app_status(&self) -> Option<u32> {
        self.end_request.map(|e| e.app_status)
    }

    /// Returns the [`ProtocolStatus`] from `FCGI_END_REQUEST` once the stream has completed.
    #[must_use]
    pub fn protocol_status(&self) -> Option<ProtocolStatus> {
        self.end_request.map(|e| e.protocol_status)
    }

    /// Reads the next chunk of `FCGI_STDOUT` response body bytes.
    ///
    /// Returns `Ok(None)` after `FCGI_END_REQUEST` (`RequestComplete`) has been received and the
    /// connection has been released back to the keepalive pool (when `keep_conn` is enabled).
    pub async fn next_body_chunk(&mut self) -> Result<Option<Bytes>, FastCgiError> {
        if let Some(chunk) = self.pending_body.take()
            && !chunk.is_empty()
        {
            self.record_body_chunk(chunk.len()).await?;
            return Ok(Some(chunk));
        }

        if self.finished {
            return Ok(None);
        }

        if self.end_request.is_some() {
            if let Some(err) = self.body_length_error() {
                self.discard_conn().await;
                return Err(err);
            }
            self.finished = true;
            self.release_conn_if_complete().await;
            return Ok(None);
        }

        loop {
            let rec_res = read_record_with_stdin(
                read_next_record_timeout(
                    self.split_read.as_mut(),
                    self.conn.as_mut(),
                    self.read_timeout,
                ),
                &mut self.stdin_task,
                &mut self.write_half,
                &mut self.stdin_broken_pipe,
            )
            .await;
            let record = match rec_res {
                Ok(rec) => rec,
                Err(err) => {
                    self.discard_conn().await;
                    return Err(err);
                }
            };

            if record.header.request_id != self.request_id {
                self.discard_conn().await;
                return Err(FastCgiError::Protocol(format!(
                    "unexpected FastCGI request_id {} (expected {})",
                    record.header.request_id, self.request_id
                )));
            }

            match record.header.record_type {
                RecordType::Stdout => {
                    if !record.content.is_empty() {
                        self.record_body_chunk(record.content.len()).await?;
                        return Ok(Some(record.content));
                    }
                    // Empty FCGI_STDOUT marks end of stdout; continue reading until FCGI_END_REQUEST.
                }
                RecordType::Stderr => {
                    append_stderr(&mut self.stderr, &record.content);
                }
                RecordType::EndRequest => {
                    let end = EndRequestBody::decode(&record.content)?;
                    self.end_request = Some(end);
                    self.finished = true;

                    if !self.stderr.is_empty() {
                        let msg = String::from_utf8_lossy(&self.stderr);
                        warn!(target: "nginora_fastcgi", stderr = %msg, "FastCGI backend emitted stderr");
                    }

                    match end.protocol_status {
                        ProtocolStatus::RequestComplete => {
                            if let Some(err) = self.body_length_error() {
                                self.discard_conn().await;
                                return Err(err);
                            }
                            self.release_conn_if_complete().await;
                            return Ok(None);
                        }
                        ProtocolStatus::Overloaded => {
                            self.discard_conn().await;
                            return Err(FastCgiError::BackendOverloaded);
                        }
                        ProtocolStatus::UnknownRole => {
                            self.discard_conn().await;
                            return Err(FastCgiError::UnknownRole);
                        }
                        ProtocolStatus::CantMpxConn => {
                            self.discard_conn().await;
                            return Err(FastCgiError::RequestAborted {
                                app_status: end.app_status,
                                protocol_status: end.protocol_status,
                            });
                        }
                    }
                }
                other => {
                    self.discard_conn().await;
                    return Err(FastCgiError::Protocol(format!(
                        "unexpected FastCGI record type {other:?} while reading response body"
                    )));
                }
            }
        }
    }

    async fn record_body_chunk(&mut self, chunk_len: usize) -> Result<(), FastCgiError> {
        let chunk_len = u64::try_from(chunk_len).map_err(|_| {
            FastCgiError::Protocol("FastCGI response body chunk length overflow".to_owned())
        })?;
        let next_len = self.body_bytes_seen.checked_add(chunk_len).ok_or_else(|| {
            FastCgiError::Protocol("FastCGI response body length overflow".to_owned())
        })?;
        if self
            .expected_content_length
            .is_some_and(|expected| next_len > expected)
        {
            self.discard_conn().await;
            return Err(FastCgiError::Protocol(
                "FastCGI response body exceeded Content-Length".to_owned(),
            ));
        }
        self.body_bytes_seen = next_len;
        Ok(())
    }

    fn body_length_error(&self) -> Option<FastCgiError> {
        self.expected_content_length
            .filter(|expected| *expected != self.body_bytes_seen)
            .map(|expected| {
                FastCgiError::Protocol(format!(
                    "FastCGI response body length mismatch (declared {expected}, received {})",
                    self.body_bytes_seen
                ))
            })
    }

    async fn release_conn_if_complete(&mut self) {
        if let Some(mut guard) = self.stdin_task.take() {
            if self.keep_conn && !self.stdin_broken_pipe {
                // Allow an already-unblocked writer task one scheduler tick to deliver write_half.
                tokio::task::yield_now().await;
                if let Some(handle) = guard.join_mut() {
                    tokio::select! {
                        biased;
                        res = handle => {
                            guard.disarm();
                            if let Ok(outcome) = res && outcome.error.is_none() {
                                self.write_half = outcome.write_half;
                            } else {
                                self.stdin_broken_pipe = true;
                            }
                        }
                        _ = std::future::ready(()) => {
                            self.stdin_broken_pipe = true;
                        }
                    }
                }
            }
            drop(guard);
        }

        if let Some(mut conn) = self.conn.take() {
            let mut reusable = self.keep_conn
                && !self.stdin_broken_pipe
                && self
                    .end_request
                    .is_some_and(|e| e.protocol_status == ProtocolStatus::RequestComplete);

            if let Some(read_half) = self.split_read.take() {
                if reusable && let Some(write_half) = self.write_half.take() {
                    match read_half.reunite(write_half) {
                        Ok(stream) => conn.restore_stream(stream),
                        Err(_) => reusable = false,
                    }
                } else {
                    drop(self.write_half.take());
                    reusable = false;
                }
            }

            conn.release(reusable).await;
        } else {
            drop(self.split_read.take());
            drop(self.write_half.take());
        }
    }

    async fn discard_conn(&mut self) {
        self.finished = true;
        drop(self.stdin_task.take());
        drop(self.split_read.take());
        drop(self.write_half.take());
        if let Some(conn) = self.conn.take() {
            conn.release(false).await;
        }
    }
}

impl StdinTaskGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

/// Polls an in-flight FastCGI record read alongside the background `stdin_task` without ever
/// cancelling or dropping `read_fut` mid-record when `stdin_task` finishes.
async fn read_record_with_stdin<F>(
    read_fut: F,
    stdin_task: &mut Option<StdinTaskGuard>,
    write_half_opt: &mut Option<FastCgiWriteHalf>,
    stdin_broken_pipe: &mut bool,
) -> Result<crate::protocol::Record, FastCgiError>
where
    F: std::future::Future<Output = Result<crate::protocol::Record, FastCgiError>>,
{
    tokio::pin!(read_fut);
    loop {
        if let Some(handle) = stdin_task.as_mut().and_then(StdinTaskGuard::join_mut) {
            tokio::select! {
                rec_res = &mut read_fut => return rec_res,
                join_res = handle => {
                    if let Some(mut guard) = stdin_task.take() {
                        guard.disarm();
                    }
                    match join_res {
                        Ok(outcome) => {
                            if let Some(err) = outcome.error {
                                if outcome.broken_pipe_after_head {
                                    *stdin_broken_pipe = true;
                                } else {
                                    return Err(err);
                                }
                            } else {
                                *write_half_opt = outcome.write_half;
                            }
                        }
                        Err(join_err) => {
                            return Err(FastCgiError::Protocol(format!(
                                "FastCGI stdin streaming task failed: {join_err}"
                            )));
                        }
                    }
                }
            }
        } else {
            return read_fut.await;
        }
    }
}

async fn read_next_record_timeout(
    split_read: Option<&mut FastCgiReadHalf>,
    conn: Option<&mut PooledConnection>,
    read_timeout: Duration,
) -> Result<crate::protocol::Record, FastCgiError> {
    if let Some(read_half) = split_read {
        return tokio::time::timeout(read_timeout, read_record(read_half))
            .await
            .map_err(|_| FastCgiError::ReadTimeout(read_timeout))?;
    }
    let conn = conn.ok_or_else(|| {
        FastCgiError::Protocol("FastCGI connection closed unexpectedly".to_owned())
    })?;
    let stream = conn.stream_mut()?;
    tokio::time::timeout(read_timeout, read_record(stream))
        .await
        .map_err(|_| FastCgiError::ReadTimeout(read_timeout))?
}

struct ExchangeStart {
    head: FastCgiResponseHeaders,
    pending_body: Bytes,
    stderr: BytesMut,
    end_request: Option<EndRequestBody>,
}

enum StartFailure {
    RetryableBeforeResponse(FastCgiError),
    Fatal(FastCgiError),
}

fn is_peer_close_error(err: &FastCgiError) -> bool {
    matches!(
        err,
        FastCgiError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
            )
    )
}

async fn write_head_and_check_reused(
    stream: &mut FastCgiStream,
    request_head: &[u8],
    send_timeout: Duration,
) -> Result<(), FastCgiError> {
    match tokio::time::timeout(send_timeout, stream.write_all(request_head)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(io_err)) => Err(FastCgiError::Io(io_err)),
        Err(_) => Err(FastCgiError::SendTimeout(send_timeout)),
    }
}

fn validate_request_content_length(
    params: &[(String, String)],
    actual_body_len: Option<u64>,
) -> Result<(), FastCgiError> {
    let mut declared = None;
    for (name, value) in params {
        if !name.eq_ignore_ascii_case("CONTENT_LENGTH") {
            continue;
        }
        if value.is_empty() {
            if declared.replace(None).is_some() {
                return Err(FastCgiError::Protocol(
                    "duplicate FastCGI CONTENT_LENGTH parameter".to_owned(),
                ));
            }
            continue;
        }
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(FastCgiError::Protocol(
                "invalid FastCGI CONTENT_LENGTH parameter".to_owned(),
            ));
        }
        let parsed = value
            .parse::<u64>()
            .map_err(|_| FastCgiError::Protocol("FastCGI CONTENT_LENGTH overflow".to_owned()))?;
        if declared.replace(Some(parsed)).is_some() {
            return Err(FastCgiError::Protocol(
                "duplicate FastCGI CONTENT_LENGTH parameter".to_owned(),
            ));
        }
    }
    if let (Some(Some(declared)), Some(actual)) = (declared, actual_body_len)
        && declared != actual
    {
        return Err(FastCgiError::Protocol(format!(
            "FastCGI CONTENT_LENGTH {declared} does not match body length {actual}"
        )));
    }
    Ok(())
}

fn request_content_length(params: &[(String, String)]) -> Result<Option<u64>, FastCgiError> {
    validate_request_content_length(params, None)?;
    Ok(params
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("CONTENT_LENGTH"))
        .and_then(|(_, value)| value.parse::<u64>().ok()))
}

async fn start_streaming_body_on_conn<B>(
    mut conn: PooledConnection,
    body: B,
    request_id: u16,
    expected_body_len: Option<u64>,
    options: FastCgiRequestOptions,
) -> Result<FastCgiResponseStream, FastCgiError>
where
    B: FastCgiBodyStream,
{
    let stream = match conn.take_stream() {
        Ok(s) => s,
        Err(err) => {
            conn.release(false).await;
            return Err(err);
        }
    };
    let (mut read_half, mut write_half) = stream.into_split();

    let send_timeout = options.send_timeout;
    let stdin_handle = tokio::spawn(async move {
        let mut body = body;
        let mut body_len = 0u64;
        while let Some(chunk_res) = poll_body_chunk(&mut body).await {
            match chunk_res {
                Ok(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    body_len = match body_len.checked_add(chunk.len() as u64) {
                        Some(total)
                            if expected_body_len.is_none_or(|expected| total <= expected) =>
                        {
                            total
                        }
                        _ => {
                            return StdinOutcome {
                                write_half: None,
                                error: Some(FastCgiError::Protocol(
                                    "streamed FastCGI body exceeds CONTENT_LENGTH".to_owned(),
                                )),
                                broken_pipe_after_head: false,
                            };
                        }
                    };
                    match tokio::time::timeout(
                        send_timeout,
                        write_stream_records_async(
                            &mut write_half,
                            RecordType::Stdin,
                            request_id,
                            &chunk,
                            false,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            let broken_pipe = is_peer_close_error(&err);
                            return StdinOutcome {
                                write_half: None,
                                error: Some(err),
                                broken_pipe_after_head: broken_pipe,
                            };
                        }
                        Err(_) => {
                            return StdinOutcome {
                                write_half: None,
                                error: Some(FastCgiError::SendTimeout(send_timeout)),
                                broken_pipe_after_head: false,
                            };
                        }
                    }
                }
                Err(err) => {
                    return StdinOutcome {
                        write_half: None,
                        error: Some(err),
                        broken_pipe_after_head: false,
                    };
                }
            }
        }

        if expected_body_len.is_some_and(|expected| expected != body_len) {
            return StdinOutcome {
                write_half: None,
                error: Some(FastCgiError::Protocol(
                    "streamed FastCGI body is shorter than CONTENT_LENGTH".to_owned(),
                )),
                broken_pipe_after_head: false,
            };
        }

        match tokio::time::timeout(send_timeout, async {
            write_empty_record_async(&mut write_half, RecordType::Stdin, request_id).await?;
            write_half.flush().await?;
            Ok::<(), FastCgiError>(())
        })
        .await
        {
            Ok(Ok(())) => StdinOutcome {
                write_half: Some(write_half),
                error: None,
                broken_pipe_after_head: false,
            },
            Ok(Err(err)) => {
                let broken_pipe = is_peer_close_error(&err);
                StdinOutcome {
                    write_half: None,
                    error: Some(err),
                    broken_pipe_after_head: broken_pipe,
                }
            }
            Err(_) => StdinOutcome {
                write_half: None,
                error: Some(FastCgiError::SendTimeout(send_timeout)),
                broken_pipe_after_head: false,
            },
        }
    });

    let mut stdin_task = Some(StdinTaskGuard(Some(stdin_handle)));
    let mut write_half_opt: Option<FastCgiWriteHalf> = None;
    let mut stdin_broken_pipe = false;
    let mut header_parser = CgiHeaderParser::new(options.max_header_bytes);
    let mut stderr = BytesMut::new();

    loop {
        let rec_res = read_record_with_stdin(
            async {
                tokio::time::timeout(options.read_timeout, read_record(&mut read_half))
                    .await
                    .map_err(|_| FastCgiError::ReadTimeout(options.read_timeout))
                    .and_then(|inner| inner)
            },
            &mut stdin_task,
            &mut write_half_opt,
            &mut stdin_broken_pipe,
        )
        .await;
        let record = match rec_res {
            Ok(rec) => rec,
            Err(err) => {
                drop(stdin_task);
                drop(read_half);
                drop(write_half_opt);
                conn.release(false).await;
                return Err(err);
            }
        };

        if record.header.request_id != request_id {
            drop(stdin_task);
            drop(read_half);
            drop(write_half_opt);
            conn.release(false).await;
            return Err(FastCgiError::Protocol(format!(
                "unexpected FastCGI request_id {} (expected {})",
                record.header.request_id, request_id
            )));
        }

        match record.header.record_type {
            RecordType::Stdout => {
                if record.content.is_empty() {
                    let head = match header_parser.finish_eof() {
                        Ok(h) => h,
                        Err(err) => {
                            drop(stdin_task);
                            drop(read_half);
                            drop(write_half_opt);
                            conn.release(false).await;
                            return Err(err);
                        }
                    };
                    return Ok(FastCgiResponseStream {
                        conn: Some(conn),
                        split_read: Some(read_half),
                        write_half: write_half_opt,
                        stdin_task,
                        stdin_broken_pipe,
                        request_id,
                        read_timeout: options.read_timeout,
                        keep_conn: options.keep_conn,
                        expected_content_length: response_content_length(&head),
                        body_bytes_seen: 0,
                        head,
                        pending_body: None,
                        stderr,
                        end_request: None,
                        finished: false,
                    });
                }

                match header_parser.feed(&record.content) {
                    Ok(HeaderParseStep::Incomplete) => {}
                    Ok(HeaderParseStep::Complete { head, body_prefix }) => {
                        return Ok(FastCgiResponseStream {
                            conn: Some(conn),
                            split_read: Some(read_half),
                            write_half: write_half_opt,
                            stdin_task,
                            stdin_broken_pipe,
                            request_id,
                            read_timeout: options.read_timeout,
                            keep_conn: options.keep_conn,
                            expected_content_length: response_content_length(&head),
                            body_bytes_seen: 0,
                            head,
                            pending_body: if body_prefix.is_empty() {
                                None
                            } else {
                                Some(body_prefix)
                            },
                            stderr,
                            end_request: None,
                            finished: false,
                        });
                    }
                    Err(err) => {
                        drop(stdin_task);
                        drop(read_half);
                        drop(write_half_opt);
                        conn.release(false).await;
                        return Err(err);
                    }
                }
            }
            RecordType::Stderr => {
                append_stderr(&mut stderr, &record.content);
            }
            RecordType::EndRequest => {
                let end = match EndRequestBody::decode(&record.content) {
                    Ok(e) => e,
                    Err(err) => {
                        drop(stdin_task);
                        drop(read_half);
                        drop(write_half_opt);
                        conn.release(false).await;
                        return Err(err);
                    }
                };
                if !stderr.is_empty() {
                    let msg = String::from_utf8_lossy(&stderr);
                    warn!(target: "nginora_fastcgi", stderr = %msg, "FastCGI backend emitted stderr");
                }
                let mapped_err = match end.protocol_status {
                    ProtocolStatus::Overloaded => Some(FastCgiError::BackendOverloaded),
                    ProtocolStatus::UnknownRole => Some(FastCgiError::UnknownRole),
                    ProtocolStatus::CantMpxConn => Some(FastCgiError::RequestAborted {
                        app_status: end.app_status,
                        protocol_status: end.protocol_status,
                    }),
                    ProtocolStatus::RequestComplete => header_parser.finish_eof().err(),
                };
                drop(stdin_task);
                drop(read_half);
                drop(write_half_opt);
                conn.release(false).await;
                return Err(mapped_err.unwrap_or_else(|| {
                    FastCgiError::HeaderParse(
                        "FastCGI backend ended request without HTTP headers".to_owned(),
                    )
                }));
            }
            other => {
                drop(stdin_task);
                drop(read_half);
                drop(write_half_opt);
                conn.release(false).await;
                return Err(FastCgiError::Protocol(format!(
                    "unexpected FastCGI record type {other:?} while reading response headers"
                )));
            }
        }
    }
}

/// Encodes `FCGI_BEGIN_REQUEST` + `FCGI_PARAMS` (+ EOF) into a small contiguous head buffer.
///
/// When `body_is_empty` is `true`, also appends the 8-byte empty `FCGI_STDIN` terminator so
/// bodyless requests still flush in a single syscall. Non-empty bodies are streamed directly in
/// `<= 65,535`-byte chunks inside [`start_exchange`] without double-buffering (`NGN-SEC-068`).
fn encode_request_head(
    request_id: u16,
    params: &[(String, String)],
    body_is_empty: bool,
    keep_conn: bool,
) -> Result<Bytes, FastCgiError> {
    let mut buf = BytesMut::with_capacity(512);
    write_begin_request(&mut buf, request_id, Role::Responder, keep_conn);
    write_params_records(
        &mut buf,
        request_id,
        params.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())),
    )?;
    if body_is_empty {
        write_empty_record(&mut buf, RecordType::Stdin, request_id);
    }
    Ok(buf.freeze())
}

/// Sends the encoded FastCGI request head, streams any non-empty `body` in `<= 65,535`-byte
/// `FCGI_STDIN` records without copying `body` into an intermediate buffer, and reads records
/// until CGI headers are parsed (or `EndRequest` arrives).
async fn start_exchange<S>(
    stream: &mut S,
    request_head: &[u8],
    body: &[u8],
    request_id: u16,
    options: FastCgiRequestOptions,
) -> Result<ExchangeStart, StartFailure>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // Write request head + chunked FCGI_STDIN records under `send_timeout`.
    let write_res = tokio::time::timeout(options.send_timeout, async {
        stream
            .write_all(request_head)
            .await
            .map_err(FastCgiError::Io)?;
        if !body.is_empty() {
            write_stream_records_async(stream, RecordType::Stdin, request_id, body, true).await?;
        }
        stream.flush().await.map_err(FastCgiError::Io)
    })
    .await;

    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            return Err(StartFailure::RetryableBeforeResponse(err));
        }
        Err(_) => {
            return Err(StartFailure::Fatal(FastCgiError::SendTimeout(
                options.send_timeout,
            )));
        }
    }

    let mut header_parser = CgiHeaderParser::new(options.max_header_bytes);
    let mut stderr = BytesMut::new();
    let mut received_any_record = false;

    loop {
        let record = match tokio::time::timeout(options.read_timeout, read_record(stream)).await {
            Ok(Ok(rec)) => rec,
            Ok(Err(err)) => {
                if !received_any_record {
                    return Err(StartFailure::RetryableBeforeResponse(err));
                }
                return Err(StartFailure::Fatal(err));
            }
            Err(_) => {
                return Err(StartFailure::Fatal(FastCgiError::ReadTimeout(
                    options.read_timeout,
                )));
            }
        };

        received_any_record = true;

        if record.header.request_id != request_id {
            return Err(StartFailure::Fatal(FastCgiError::Protocol(format!(
                "unexpected FastCGI request_id {} (expected {})",
                record.header.request_id, request_id
            ))));
        }

        match record.header.record_type {
            RecordType::Stdout => {
                if record.content.is_empty() {
                    // STDOUT closed before header terminator.
                    let head = header_parser.finish_eof().map_err(StartFailure::Fatal)?;
                    return Ok(ExchangeStart {
                        head,
                        pending_body: Bytes::new(),
                        stderr,
                        end_request: None,
                    });
                }

                match header_parser
                    .feed(&record.content)
                    .map_err(StartFailure::Fatal)?
                {
                    HeaderParseStep::Incomplete => {}
                    HeaderParseStep::Complete { head, body_prefix } => {
                        return Ok(ExchangeStart {
                            head,
                            pending_body: body_prefix,
                            stderr,
                            end_request: None,
                        });
                    }
                }
            }
            RecordType::Stderr => {
                append_stderr(&mut stderr, &record.content);
            }
            RecordType::EndRequest => {
                let end = EndRequestBody::decode(&record.content).map_err(StartFailure::Fatal)?;
                if !stderr.is_empty() {
                    let msg = String::from_utf8_lossy(&stderr);
                    warn!(target: "nginora_fastcgi", stderr = %msg, "FastCGI backend emitted stderr");
                }
                match end.protocol_status {
                    ProtocolStatus::Overloaded => {
                        return Err(StartFailure::Fatal(FastCgiError::BackendOverloaded));
                    }
                    ProtocolStatus::UnknownRole => {
                        return Err(StartFailure::Fatal(FastCgiError::UnknownRole));
                    }
                    ProtocolStatus::CantMpxConn => {
                        return Err(StartFailure::Fatal(FastCgiError::RequestAborted {
                            app_status: end.app_status,
                            protocol_status: end.protocol_status,
                        }));
                    }
                    ProtocolStatus::RequestComplete => {
                        // Ended before headers completed -> report header parse error cleanly.
                        let head = header_parser.finish_eof().map_err(StartFailure::Fatal)?;
                        return Ok(ExchangeStart {
                            head,
                            pending_body: Bytes::new(),
                            stderr,
                            end_request: Some(end),
                        });
                    }
                }
            }
            other => {
                return Err(StartFailure::Fatal(FastCgiError::Protocol(format!(
                    "unexpected FastCGI record type {other:?} while reading response headers"
                ))));
            }
        }
    }
}

async fn collect_bounded_response(
    mut stream: FastCgiResponseStream,
    max_body_bytes: usize,
) -> Result<FastCgiResponse, FastCgiError> {
    let head = stream.head().clone();
    let mut body_buf = BytesMut::new();
    while let Some(chunk) = stream.next_body_chunk().await? {
        let next_len = body_buf.len().checked_add(chunk.len()).ok_or_else(|| {
            FastCgiError::Protocol("FastCGI buffered response body size overflow".to_owned())
        })?;
        if next_len > max_body_bytes {
            return Err(FastCgiError::Protocol(format!(
                "FastCGI buffered response body exceeds maximum of {max_body_bytes} bytes"
            )));
        }
        body_buf.extend_from_slice(&chunk);
    }

    Ok(FastCgiResponse {
        status: head.status,
        reason: head.reason,
        x_accel_redirect: head.x_accel_redirect,
        x_accel_buffering: head.x_accel_buffering,
        x_accel_expires: head.x_accel_expires,
        headers: head.headers,
        body: body_buf.freeze(),
        stderr: Bytes::copy_from_slice(stream.stderr()),
        app_status: stream.app_status().unwrap_or(0),
        protocol_status: stream
            .protocol_status()
            .unwrap_or(ProtocolStatus::RequestComplete),
    })
}

fn response_content_length(head: &FastCgiResponseHeaders) -> Option<u64> {
    head.headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<u64>().ok())
}

fn append_stderr(dst: &mut BytesMut, chunk: &[u8]) {
    if chunk.is_empty() || dst.len() >= MAX_STDERR_BYTES {
        return;
    }
    let remaining = MAX_STDERR_BYTES.saturating_sub(dst.len());
    let to_copy = chunk.len().min(remaining);
    if let Some(slice) = chunk.get(..to_copy) {
        dst.extend_from_slice(slice);
    }
}
