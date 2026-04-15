# Error Handling

## OpenSSL Error Model

OpenSSL maintains a **per-thread error queue**. When a C function fails, it pushes one
or more error records onto this queue before returning an error indicator (usually 0 or
`NULL`). The caller is responsible for draining the queue.

Relevant C API (`/usr/include/openssl/err.h`):

```c
// Drain one entry from the queue (returns 0 when empty)
unsigned long ERR_get_error(void);

// OpenSSL 3.0+ — drain one entry with full metadata
unsigned long ERR_get_error_all(
    const char **file, int *line,
    const char **func,
    const char **data, int *flags
);

// Inspect without draining
unsigned long ERR_peek_error(void);

// Decode error code components
int  ERR_GET_LIB(unsigned long code);
int  ERR_GET_REASON(unsigned long code);
int  ERR_GET_RFLAGS(unsigned long code);

// Human-readable strings (borrowed const pointers — do not free)
const char *ERR_reason_error_string(unsigned long code);
const char *ERR_lib_error_string(unsigned long code);

// Cross-thread capture
OSSL_ERR_STATE *OSSL_ERR_STATE_new(void);
void            OSSL_ERR_STATE_save(OSSL_ERR_STATE *es);
void            OSSL_ERR_STATE_restore(const OSSL_ERR_STATE *es);
void            OSSL_ERR_STATE_free(OSSL_ERR_STATE *es);
```

## Rust Representation

### `Error` — single error record

```rust
pub struct Error {
    /// Packed OpenSSL error code (decompose via `lib()` / `reason()`).
    code: u64,
    /// Human-readable reason string, if OpenSSL knows one.
    reason: Option<String>,
    /// Library name string, if OpenSSL knows one.
    lib: Option<String>,
    /// C source file where the error was raised.
    file: Option<String>,
    /// C function where the error was raised.
    func: Option<String>,
    /// Caller-supplied data string attached to the error record.
    data: Option<String>,
}

impl Error {
    pub fn code(&self) -> u64;
    pub fn lib(&self) -> Option<&str>;
    pub fn reason(&self) -> Option<&str>;
    pub fn file(&self) -> Option<&str>;
    pub fn func(&self) -> Option<&str>;
    pub fn data(&self) -> Option<&str>;
}

impl fmt::Display for Error { /* "reason (lib:X) in func: data" */ }
```

**Implementation note**: Fields are owned `String` values (not `&'static str`).
`ERR_get_error_all` returns `const char *` pointers into OpenSSL's static tables for
`file` and `func`, but the `data` field may be heap-allocated by OpenSSL
(`ERR_TXT_MALLOCED` flag). All fields are copied eagerly into owned strings on drain.

### `ErrorStack` — full queue snapshot

```rust
pub struct ErrorStack(Vec<Error>);

impl ErrorStack {
    /// Drain the current thread's OpenSSL error queue into a new ErrorStack.
    /// Call this immediately after a C function returns failure.
    pub(crate) fn drain() -> Self;

    pub fn is_empty(&self) -> bool;

    /// Iterate over the individual error records.
    pub fn errors(&self) -> impl Iterator<Item = &Error>;
}

impl fmt::Display for ErrorStack { /* join errors with "; " */ }
impl std::error::Error for ErrorStack {}
```

**Implementation note**: `ErrorStack` wraps a plain `Vec<Error>`, not `SmallVec`.
The `errors()` method returns `impl Iterator<Item = &Error>` (not `&[Error]`).

### Helper macro for C call sites

```rust
/// Call a C function expecting 1 on success, 0 on failure.
/// Drains the error queue and wraps in Err on failure.
macro_rules! ossl_call {
    ($expr:expr) => {{
        let ret = unsafe { $expr };
        if ret != 1 {
            return Err(ErrorStack::drain());
        }
        ret
    }};
}

/// Same but expects non-NULL pointer on success.
macro_rules! ossl_ptr {
    ($expr:expr) => {{
        let ptr = unsafe { $expr };
        if ptr.is_null() {
            return Err(ErrorStack::drain());
        }
        ptr
    }};
}
```

## Usage Pattern

Every public function that calls into OpenSSL follows this pattern:

```rust
pub fn update(&mut self, data: &[u8]) -> Result<(), ErrorStack> {
    crate::ossl_call!(EVP_DigestUpdate(
        self.ctx.as_mut_ptr(),
        data.as_ptr() as *const _,
        data.len(),
    ));
    Ok(())
}
```

## Cross-Thread Error Capture

When an async runtime moves work between threads, the per-thread error queue can be
lost. Use `OSSL_ERR_STATE` to capture and restore:

```rust
pub struct ErrState { ptr: *mut OSSL_ERR_STATE }

impl ErrState {
    pub fn save() -> Self {
        let ptr = unsafe { OSSL_ERR_STATE_new() };
        unsafe { OSSL_ERR_STATE_save(ptr) };
        ErrState { ptr }
    }
    pub fn restore(self) { /* OSSL_ERR_STATE_restore + consume self */ }
}

impl Drop for ErrState {
    fn drop(&mut self) { unsafe { OSSL_ERR_STATE_free(self.ptr) } }
}
```

## Design Notes

- **Never ignore the error queue** — even when not returning `Err`, call
  `ERR_clear_error()` before a call when the result of prior operations is
  intentionally ignored (e.g., speculative checks).
- **Owned strings** — all `Error` fields are `Option<String>`. Static lifetime
  promises from OpenSSL are not exposed to callers; this avoids unsoundness if
  a provider ever returns non-static strings.
- **Data strings** — the `data` field is heap-allocated by OpenSSL when the
  `ERR_TXT_MALLOCED` flag is set; non-malloced data is still copied to avoid
  lifetime coupling with the C stack.
- **`errors()` returns an iterator** — not `&[Error]` — so the internal `Vec`
  layout is not part of the public API.
