# OSSL_PARAM — Parameter Passing

## OpenSSL Model

OpenSSL 3.x passes configuration to algorithms and key operations through arrays of
`OSSL_PARAM` structures. Each entry is a key→value pair:

```c
typedef struct {
    const char *key;        // NUL-terminated parameter name
    unsigned int data_type; // OSSL_PARAM_INTEGER, OCTET_STRING, UTF8_STRING, …
    void *data;             // pointer to caller-owned buffer
    size_t data_size;       // size of buffer
    size_t return_size;     // filled by get_params(); OSSL_PARAM_UNMODIFIED if not set
} OSSL_PARAM;
```

Arrays are terminated with `OSSL_PARAM_END`. Built with `OSSL_PARAM_BLD`.

Relevant headers:
- `/usr/include/openssl/params.h` — type constants, accessors
- `/usr/include/openssl/param_build.h` — `OSSL_PARAM_BLD` builder

## Rust Design

### `ParamBuilder<'a>`

```rust
pub struct ParamBuilder<'a> {
    ptr: *mut OSSL_PARAM_BLD,
    _lifetime: PhantomData<&'a [u8]>,
}

impl<'a> ParamBuilder<'a> {
    pub fn new() -> Result<Self, ErrorStack>;

    // Integer types — copied into builder's internal storage
    pub fn push_int(self, key: &CStr, val: i32) -> Result<Self, ErrorStack>;
    pub fn push_uint(self, key: &CStr, val: u32) -> Result<Self, ErrorStack>;
    pub fn push_uint64(self, key: &CStr, val: u64) -> Result<Self, ErrorStack>;
    pub fn push_size(self, key: &CStr, val: usize) -> Result<Self, ErrorStack>;

    // Octet string — data is COPIED into the OSSL_PARAM_BLD internal buffer
    // (OSSL_PARAM_BLD_push_octet_string).  No lifetime constraint on the slice.
    pub fn push_octet_slice(self, key: &CStr, val: &[u8]) -> Result<Self, ErrorStack>;

    // Octet pointer — stores a raw pointer into `val` (zero-copy).
    // The lifetime is narrowed: 'b must be at least 'a ('a: 'b).
    // Returns ParamBuilder<'b> so the borrow checker enforces that val
    // outlives the resulting Params array.
    pub fn push_octet_ptr<'b>(self, key: &CStr, val: &'b [u8])
        -> Result<ParamBuilder<'b>, ErrorStack>
    where
        'a: 'b;

    // UTF-8 string — data is COPIED into internal buffer
    // (OSSL_PARAM_BLD_push_utf8_string).
    pub fn push_utf8_string(self, key: &CStr, val: &CStr) -> Result<Self, ErrorStack>;

    // UTF-8 pointer — accepts a &'static CStr for API clarity, but copies
    // via push_utf8_string because OSSL_PARAM_BLD_push_utf8_ptr is not
    // reliably available across OpenSSL builds.  The copy is negligible
    // for the short algorithm-name strings this is used for.
    pub fn push_utf8_ptr(self, key: &CStr, val: &'static CStr) -> Result<Self, ErrorStack>;

    /// Build the finalized OSSL_PARAM array. Consumes the builder.
    pub fn build(self) -> Result<Params<'a>, ErrorStack>;
}

impl Drop for ParamBuilder<'_> {
    fn drop(&mut self) { unsafe { OSSL_PARAM_BLD_free(self.ptr) } }
}
```

**Copy vs pointer — reality table:**

| Method             | C function                              | Copies? | Lifetime constraint |
|--------------------|-----------------------------------------|---------|---------------------|
| `push_int`         | `OSSL_PARAM_BLD_push_int`               | n/a     | None                |
| `push_uint`        | `OSSL_PARAM_BLD_push_uint`              | n/a     | None                |
| `push_uint64`      | `OSSL_PARAM_BLD_push_uint64`            | n/a     | None                |
| `push_size`        | `OSSL_PARAM_BLD_push_size_t`            | n/a     | None                |
| `push_octet_slice` | `OSSL_PARAM_BLD_push_octet_string`      | **Yes** | None                |
| `push_octet_ptr`   | `OSSL_PARAM_BLD_push_octet_ptr`         | **No**  | `'a` → `'b` shrink  |
| `push_utf8_string` | `OSSL_PARAM_BLD_push_utf8_string`       | **Yes** | None                |
| `push_utf8_ptr`    | `OSSL_PARAM_BLD_push_utf8_string` (!)   | **Yes** | `'static` required  |

**Note on `push_utf8_ptr`**: despite the name, the implementation copies via
`push_utf8_string`. `OSSL_PARAM_BLD_push_utf8_ptr` is not available in all OpenSSL
distributions. The `'static` signature is kept for intent documentation; the actual
behaviour is a copy of a short string literal.

**Note on `push_int` / `push_uint` types**: the integer push methods use `i32` / `u32`
(not `i64` / `u64`). Use `push_uint64` for 64-bit values such as scrypt's `n` factor.

### `Params<'a>`

```rust
pub struct Params<'a> {
    ptr: *mut OSSL_PARAM,
    _lifetime: PhantomData<&'a [u8]>,
}

impl<'a> Params<'a> {
    /// Borrow as a const pointer for passing to `set_params` or `init`.
    pub(crate) fn as_ptr(&self) -> *const OSSL_PARAM;
}

impl Drop for Params<'_> {
    fn drop(&mut self) { unsafe { OSSL_PARAM_free(self.ptr) } }
}
```

### `null_params()` — crate-internal null sentinel

```rust
/// Returns a null `*const OSSL_PARAM` pointer for optional parameter arguments.
pub(crate) fn null_params() -> *const OSSL_PARAM { ptr::null() }
```

Used by modules that call OpenSSL functions which accept `NULL` to mean "no params".

## Usage Pattern

```rust
// Builder chain — note the ? on new()
let params = ParamBuilder::new()?
    .push_utf8_string(c"pad-mode", c"oaep")?
    .push_utf8_string(c"oaep-digest", c"SHA-256")?
    .build()?;

// Pass to an OpenSSL function
ctx.set_params(&params)?;
```

## Design Notes

- **`ParamBuilder::new()` returns `Result`** — unlike many builders, this one can
  fail immediately (OpenSSL heap allocation). Always use `?` after the call.
- **Builder is consumed by each push** — the fluent API takes `self` and returns
  `Self` on success. A push failure returns `Err` and the builder is dropped.
- **`mem::forget` in `build()`** — to avoid a double-free, `build()` uses
  `std::mem::forget(self)` to prevent `Drop` from running on the builder after
  transferring its pointer to `OSSL_PARAM_BLD_to_param`.
- **`push_octet_ptr` lifetime shrinking** — returning `ParamBuilder<'b>` (where
  `'b ≤ 'a`) is the key Rust safety mechanism: it prevents the resulting `Params`
  from outliving the borrowed slice.
- **`OSSL_PARAM_END` sentinel** — always added automatically by
  `OSSL_PARAM_BLD_to_param`. Never needs to be added manually.
