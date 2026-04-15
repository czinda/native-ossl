// Always register ossl400 as a known cfg name so the unexpected_cfgs lint is
// satisfied regardless of which OpenSSL version is installed.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(ossl400)");

    // native-ossl-sys has `links = "ssl"`, so its `cargo::metadata=OSSL400=1`
    // is forwarded here as the DEP_SSL_OSSL400 environment variable.
    if std::env::var("DEP_SSL_OSSL400").is_ok() {
        println!("cargo::rustc-cfg=ossl400");
    }
}
