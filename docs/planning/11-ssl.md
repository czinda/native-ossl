# SSL/TLS

## OpenSSL Model

TLS involves three C types:
- `SSL_CTX` — per-application context (shared configuration: certs, keys, ciphers)
- `SSL` — per-connection state (one handshake/session per object)
- `SSL_SESSION` — resumable session (reference-counted)

Key facts about the C API that shaped the Rust design:
- `SSL_CTX_set_min_proto_version` and `SSL_CTX_set_max_proto_version` are **C macros**
  wrapping `SSL_CTX_ctrl(ctx, 123/124, version, NULL)`.  Bindgen cannot expose them.
- `SSL_set_tlsext_host_name` is a **C macro** wrapping `SSL_ctrl(s, 55, 0, name)`.
- `SSL` has **no `up_ref`** — each connection object has exclusive ownership.
- `SSL_set_bio` **transfers ownership** of the supplied BIOs to the `SSL` object.

## Rust Types

### `TlsVersion` — protocol version selector

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    Tls12 = 0x0303,
    Tls13 = 0x0304,
}
```

Passed to `SslCtx::set_min_proto_version` / `set_max_proto_version`.

### `SslVerifyMode` — verify flags

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SslVerifyMode(i32);

impl SslVerifyMode {
    pub const NONE: Self = SslVerifyMode(0x00);
    pub const PEER: Self = SslVerifyMode(0x01);
    pub const FAIL_IF_NO_PEER_CERT: Self = SslVerifyMode(0x02);

    pub fn or(self, other: Self) -> Self;
}
```

### `SslIoError` — non-blocking I/O error

```rust
#[derive(Debug)]
pub enum SslIoError {
    WantRead,             // SSL_ERROR_WANT_READ  (2)
    WantWrite,            // SSL_ERROR_WANT_WRITE (3)
    ZeroReturn,           // SSL_ERROR_ZERO_RETURN (6) — peer closed cleanly
    Syscall(ErrorStack),  // SSL_ERROR_SYSCALL    (5)
    Ssl(ErrorStack),      // SSL_ERROR_SSL        (all others with stack)
    Other(i32),           // unexpected error code with empty stack
}

impl std::error::Error for SslIoError {}
impl fmt::Display for SslIoError {}
```

### `ShutdownResult`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownResult {
    Sent,     // first close_notify sent; call shutdown() again
    Complete, // bidirectional shutdown finished
}
```

### `SslCtx` — shared TLS context

```rust
pub struct SslCtx { ptr: *mut sys::SSL_CTX }

impl SslCtx {
    /// Generic context (TLS_method).
    pub fn new() -> Result<Self, ErrorStack>;
    /// Client-only context (TLS_client_method).
    pub fn new_client() -> Result<Self, ErrorStack>;
    /// Server-only context (TLS_server_method).
    pub fn new_server() -> Result<Self, ErrorStack>;

    /// Set minimum TLS version.
    /// Calls SSL_CTX_ctrl(ctx, 123, ver as i64, NULL) directly (macro workaround).
    pub fn set_min_proto_version(&self, ver: TlsVersion) -> Result<(), ErrorStack>;
    pub fn set_max_proto_version(&self, ver: TlsVersion) -> Result<(), ErrorStack>;

    pub fn set_verify(&self, mode: SslVerifyMode);

    pub fn set_cipher_list(&self, list: &CStr) -> Result<(), ErrorStack>;
    pub fn set_ciphersuites(&self, list: &CStr) -> Result<(), ErrorStack>;

    pub fn use_certificate(&self, cert: &X509) -> Result<(), ErrorStack>;
    pub fn use_private_key<T: HasPrivate>(&self, key: &Pkey<T>) -> Result<(), ErrorStack>;
    pub fn check_private_key(&self) -> Result<(), ErrorStack>;

    pub fn set_default_verify_paths(&self) -> Result<(), ErrorStack>;

    /// Disable session caching (SSL_CTX_ctrl with SSL_CTRL_SET_SESS_CACHE_MODE=44).
    pub fn disable_session_cache(&self);

    pub fn new_ssl(&self) -> Result<Ssl, ErrorStack>;
}

impl Clone for SslCtx { /* SSL_CTX_up_ref */ }
impl Drop  for SslCtx { /* SSL_CTX_free  */ }
unsafe impl Send for SslCtx {}
unsafe impl Sync for SslCtx {}
```

**No `SslBuilder`**: the builder pattern was dropped in favour of direct methods on
`SslCtx`.  The `new_client()` / `new_server()` constructors capture the common role
distinction without needing a separate builder type.

### `Ssl` — per-connection state

```rust
pub struct Ssl { ptr: *mut sys::SSL }

impl Ssl {
    /// Attach a single duplex BIO (e.g. one end of a BIO_new_bio_pair).
    /// Transfers ownership; rbio == wbio, OpenSSL takes only one ref.
    pub fn set_bio_duplex(&mut self, bio: Bio);

    /// Attach separate read and write BIOs.
    /// Transfers ownership of both.
    pub fn set_bio(&mut self, rbio: Bio, wbio: Bio);

    /// Set SNI hostname.
    /// Calls SSL_ctrl(s, 55 /*SSL_CTRL_SET_TLSEXT_HOSTNAME*/, 0, name) directly.
    pub fn set_hostname(&mut self, hostname: &CStr) -> Result<(), ErrorStack>;

    pub fn set_connect_state(&mut self);
    pub fn set_accept_state(&mut self);

    pub fn connect(&mut self) -> Result<(), SslIoError>;
    pub fn accept(&mut self)  -> Result<(), SslIoError>;
    pub fn do_handshake(&mut self) -> Result<(), SslIoError>;

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, SslIoError>;
    pub fn write(&mut self, buf: &[u8])    -> Result<usize, SslIoError>;

    pub fn shutdown(&mut self) -> Result<ShutdownResult, ErrorStack>;

    /// Returns owned X509 (increments ref count via X509_up_ref).
    pub fn peer_certificate(&self) -> Option<X509>;

    pub fn get1_session(&self) -> Option<SslSession>;
    pub fn set_session(&mut self, session: &SslSession) -> Result<(), ErrorStack>;
}

impl Drop for Ssl { /* SSL_free */ }
unsafe impl Send for Ssl {}  // exclusive ownership makes Send safe
// NOTE: Ssl is !Clone — no SSL_up_ref exists
```

### `SslSession` — resumable session

```rust
pub struct SslSession { ptr: *mut sys::SSL_SESSION }

impl Clone for SslSession { /* SSL_SESSION_up_ref */ }
impl Drop  for SslSession { /* SSL_SESSION_free  */ }
unsafe impl Send for SslSession {}
unsafe impl Sync for SslSession {}
```

## In-Memory BIO Pair for Testing

`BIO_new_bio_pair` creates two linked in-memory BIOs for testing handshakes without
a socket:

```rust
// Data written to bio1 is readable from bio2 (and vice versa).
BIO_new_bio_pair(&mut bio1, 0, &mut bio2, 0);

// Client uses bio1 for both read and write.
// OpenSSL handles rbio == wbio by taking only one ref.
client_ssl.set_bio_duplex(Bio::from_ptr_owned(bio1));
server_ssl.set_bio_duplex(Bio::from_ptr_owned(bio2));
```

Drive the handshake by alternating `SSL_connect` / `SSL_accept` calls until both return
`Ok(())`:

```rust
loop {
    match client.connect() { Ok(()) => break client_done = true, Err(WantRead|WantWrite) => {}, Err(e) => return Err(e) }
    match server.accept()  { Ok(()) => break server_done = true, Err(WantRead|WantWrite) => {}, Err(e) => return Err(e) }
    if client_done && server_done { break; }
}
```

## Protocol Version Constants

| Constant    | Value    | Usage                         |
|-------------|----------|-------------------------------|
| TLS 1.2     | `0x0303` | `TlsVersion::Tls12`           |
| TLS 1.3     | `0x0304` | `TlsVersion::Tls13`           |
| ctrl MIN    | `123`    | `SSL_CTRL_SET_MIN_PROTO_VERSION` |
| ctrl MAX    | `124`    | `SSL_CTRL_SET_MAX_PROTO_VERSION` |
| SNI ctrl    | `55`     | `SSL_CTRL_SET_TLSEXT_HOSTNAME`   |
| sess cache  | `44`     | `SSL_CTRL_SET_SESS_CACHE_MODE`   |

## Design Notes

- **Methods take `&self` not `&mut self` on `SslCtx`**: the underlying C functions take
  `SSL_CTX *` but do not invalidate shared state; `&self` allows multiple threads to
  configure from the same `Arc<SslCtx>`.
- **`set_bio_duplex` vs `set_bio`**: the duplex variant handles the common BIO-pair
  case where rbio == wbio.  Both use `std::mem::forget` to transfer ownership without
  double-free.
- **`shutdown` returns `Result<ShutdownResult, ErrorStack>`** (not `SslIoError`) because
  the BIO I/O errors that cause WantRead/WantWrite during shutdown are signalled
  differently; `ShutdownResult::Sent` covers the "first phase done" case.
- **`Ssl` is `Send` but not `Sync`**: exclusive ownership means moving it to another
  thread is safe, but sharing a reference across threads is not.
- **QUIC**: OpenSSL 3.x provides QUIC support via `quic.h`. A separate `QuicConn`
  type would be needed; not covered here.
