# BIO — Basic I/O Abstraction

## OpenSSL Model

`BIO` is OpenSSL's pluggable I/O layer. A BIO can represent a memory buffer, file, socket,
SSL connection, or filter. BIOs are chained: data written to the head flows through each
link. The most relevant BIO types for a crypto wrapper are memory BIOs.

Relevant header: `/usr/include/openssl/bio.h`

### Key functions

```c
// Lifecycle
BIO *BIO_new(const BIO_METHOD *type);
int  BIO_free(BIO *a);        // decrements refcount; frees when it hits 0
void BIO_free_all(BIO *a);    // frees entire chain
int  BIO_up_ref(BIO *a);      // increment refcount (returns 1 on success)

// Memory BIO types
const BIO_METHOD *BIO_s_mem(void);               // writable, owns its buffer
BIO *BIO_new_mem_buf(const void *buf, int len);  // read-only view, NO copy

// Reading back from writable memory BIO
long BIO_get_mem_data(BIO *b, char **pp);  // borrows internal buffer pointer
int  BIO_get_mem_ptr(BIO *b, BUF_MEM **pp); // borrows BUF_MEM struct

// I/O
int BIO_read(BIO *b, void *data, int len);
int BIO_write(BIO *b, const void *data, int len);
int BIO_read_ex(BIO *b, void *data, size_t dlen, size_t *readbytes);
int BIO_write_ex(BIO *b, const void *data, size_t dlen, size_t *written);
int BIO_pending(const BIO *b);   // bytes available to read
int BIO_wpending(const BIO *b);  // bytes waiting to write

// Chaining
BIO *BIO_push(BIO *b, BIO *append);  // returns new head; transfers ownership
BIO *BIO_pop(BIO *b);               // removes b from chain, returns next
BIO *BIO_find_type(BIO *b, int bio_type);
BIO *BIO_next(BIO *b);             // borrowed next link
```

## Rust Types

### `MemBio` — writable memory BIO

Owns its internal buffer. Used as the output target for PEM/DER encoding functions.

```rust
pub struct MemBio {
    ptr: *mut BIO,
}

impl MemBio {
    /// Create a new writable memory BIO (BIO_s_mem).
    pub fn new() -> Result<Self, ErrorStack>;

    /// Borrow the data written so far. Pointer is valid until the next write
    /// or until the BIO is dropped.
    pub fn data(&self) -> &[u8];

    /// Consume the BIO and return its contents as an owned Vec<u8>.
    pub fn into_vec(self) -> Vec<u8>;

    /// Write raw bytes into the BIO.
    pub fn write(&mut self, data: &[u8]) -> Result<(), ErrorStack>;

    pub(crate) fn as_mut_ptr(&mut self) -> *mut BIO;
    pub(crate) fn as_ptr(&self) -> *const BIO;
}

impl Drop for MemBio {
    fn drop(&mut self) { unsafe { BIO_free(self.ptr) }; }
}
```

**`data()`** calls `BIO_get_mem_data` which returns a borrowed pointer into the BIO's
internal buffer. The lifetime is tied to `&self`; it is invalidated by any write call.

### `MemBioBuf<'a>` — read-only zero-copy view

Wraps `BIO_new_mem_buf`. The BIO does NOT copy the input bytes; it holds a pointer into
the caller's slice. The lifetime `'a` prevents the slice from being dropped while the BIO
is live.

```rust
pub struct MemBioBuf<'a> {
    ptr: *mut BIO,
    _phantom: PhantomData<&'a [u8]>,
}

impl<'a> MemBioBuf<'a> {
    /// Create a read-only BIO backed by `data` without copying.
    pub fn new(data: &'a [u8]) -> Result<Self, ErrorStack>;

    pub(crate) fn as_mut_ptr(&mut self) -> *mut BIO;
}

impl Drop for MemBioBuf<'_> {
    fn drop(&mut self) { unsafe { BIO_free(self.ptr) }; }
}
```

**Use case**: Pass `&[u8]` PEM or DER data directly to OpenSSL's read functions without
copying into a separate buffer:

```rust
let bio = MemBioBuf::new(pem_bytes)?;
let cert = unsafe { PEM_read_bio_X509(bio.as_mut_ptr(), ...) };
```

### `Bio` — reference-counted generic BIO

For cases where a BIO needs to be shared (e.g., passed to an SSL connection and also
retained by the caller), use an `Arc`-backed wrapper:

```rust
pub struct Bio {
    ptr: *mut BIO,
}

impl Bio {
    pub fn from_raw(ptr: *mut BIO) -> Self; // takes ownership
    pub fn clone_ref(&self) -> Self {       // increments refcount
        unsafe { BIO_up_ref(self.ptr) };
        Bio { ptr: self.ptr }
    }
    pub(crate) fn as_mut_ptr(&mut self) -> *mut BIO;
}

impl Drop for Bio {
    fn drop(&mut self) { unsafe { BIO_free(self.ptr) }; }
}

// Callers can wrap in Arc for true shared ownership:
// let bio: Arc<Mutex<Bio>> = Arc::new(Mutex::new(Bio::from_raw(ptr)));
```

## BIO Chaining

```rust
impl Bio {
    /// Push `filter` after self in the chain. Returns self (as new chain head).
    /// Transfers ownership of `filter` into the chain.
    pub fn push(mut self, filter: Bio) -> Self {
        unsafe { BIO_push(self.ptr, ManuallyDrop::new(filter).ptr) };
        self
    }

    /// Remove self from the chain; returns the next BIO (borrowed).
    pub fn pop(&mut self) -> Option<&mut Bio>;
}
```

**Ownership semantics**: `BIO_push` inserts `filter` after `self` and the chain head
takes responsibility for freeing all links via `BIO_free_all`. In Rust, the chain head
(`Bio`) holds ownership of the entire chain; individual links must not be freed separately
after being pushed.

## Usage Patterns

### Encoding output (PEM/DER write)

```rust
let mut bio = MemBio::new()?;
unsafe { PEM_write_bio_X509(bio.as_mut_ptr(), x509.as_ptr()) };
let pem_bytes: &[u8] = bio.data();
```

### Decoding input (PEM/DER read) — zero-copy

```rust
let mut bio = MemBioBuf::new(pem_input)?;
let x509 = unsafe { PEM_read_bio_X509(bio.as_mut_ptr(), null_mut(), None, null_mut()) };
```

### SSL transport

```rust
// Caller creates two BIOs (read / write sides of a socket)
let rbio = Bio::from_raw(/* socket read BIO */);
let wbio = Bio::from_raw(/* socket write BIO */);
ssl.set_bio(rbio, wbio);  // SSL_set_bio takes ownership
```

## DER vs PEM: Two Zero-Copy Input Paths

OpenSSL provides two ways to read data without copying.  Which to use depends on the
encoding:

### PEM — use `MemBioBuf<'a>` (BIO path)

PEM is line-oriented text.  OpenSSL reads it through a `BIO`.  `BIO_new_mem_buf`
creates a BIO that borrows the caller's slice without copying:

```rust
let mut bio = MemBioBuf::new(pem_input)?;          // zero-copy borrow
let x509 = PEM_read_bio_X509(bio.as_mut_ptr(), …); // OpenSSL reads through bio
// pem_input is untouched; bio just holds a pointer into it
```

BIO tracks its own read position internally.  The slice `pem_input` must remain valid
for the life of the `MemBioBuf`.

### DER — use `d2i_*` directly (cursor path)

DER is binary.  No BIO is needed.  The `d2i_*` functions read directly from a
`const unsigned char **pp` pointer-to-pointer:

```c
// C signature (expanded from DECLARE_ASN1_ENCODE_FUNCTIONS):
X509 *d2i_X509(X509 **a, const unsigned char **in, long len);
//                                              ^^^
//                        OpenSSL updates *in to point past the consumed bytes
```

The actual implementation takes `&[u8]` — it stores a local pointer to the slice data
and passes it to `d2i_X509`, without exposing cursor advancement:

```rust
// impl X509:
pub fn from_der(der: &[u8]) -> Result<Self, ErrorStack> {
    let mut der_ptr = der.as_ptr();
    let len = i64::try_from(der.len()).expect("DER slice too large for i64");
    let ptr = unsafe {
        sys::d2i_X509(
            std::ptr::null_mut(),
            std::ptr::addr_of_mut!(der_ptr),
            len,
        )
    };
    // …
}
```

This consumes the full slice.  There is **no cursor variant** — the whole slice is
treated as a single DER object:

```rust
// Parse one DER certificate (full slice):
let cert = X509::from_der(der_bytes)?;
```

The `MemBioBuf` pattern (via `BIO_new_mem_buf`) is used for PEM parsing:

```rust
// PEM — zero-copy via MemBioBuf:
let cert = X509::from_pem(pem_bytes)?;
```

### What is and is not zero-copy

| Layer | Zero-copy? | Reason |
|---|---|---|
| Reading raw bytes from `&[u8]` | **Yes** | `d2i_*` reads from caller's pointer; `MemBioBuf` borrows without copy |
| Parsed representation (`X509`, `EVP_PKEY`) | **No** | OpenSSL always builds its own ASN.1 tree |
| Key material (BigNums, EC points) | **No** | Copied into OpenSSL-managed memory (may be zeroized on free) |

The "no-copy" layer for key material is correct and intentional: OpenSSL manages key
memory independently so it can apply guard pages, constant-time operations, and
zeroization on `EVP_PKEY_free`.

## Design Notes

- **`BIO_new_mem_buf` does not copy** — this is the central zero-copy mechanism for
  input data in PEM/DER parsing. The `MemBioBuf<'a>` lifetime enforces the safety
  contract at the type level.
- **`BIO_get_mem_data` borrows** — the returned pointer is valid until the next write
  or free. `MemBio::data()` returns a slice lifetime-bound to `&self`.
- **`BIO_free` vs `BIO_free_all`** — a standalone BIO uses `BIO_free`; a chain head
  uses `BIO_free_all`. The `Bio::push` API transfers all link ownership to the head,
  so `Drop` should call `BIO_free_all`. Single BIOs use `BIO_free`.
- **`BIO_up_ref` returns int** — 1 on success, 0 on failure (out of memory). Panic
  on failure is acceptable (follows kryoptic's pattern); this cannot be returned as an
  error from `Clone`.
