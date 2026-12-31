//! Version metadata and dependency version details matching libarchive 3.8.12.

/// Numeric libarchive version (`a * 1_000_000 + b * 1_000 + c` for `a.b.c`).
pub const ARCHIVE_VERSION_NUMBER: u32 = 3_008_012;

/// Major version component.
pub const ARCHIVE_VERSION_MAJOR: u32 = 3;
/// Minor version component.
pub const ARCHIVE_VERSION_MINOR: u32 = 8;
/// Patch version component.
pub const ARCHIVE_VERSION_PATCH: u32 = 12;

/// Version-only string (`ARCHIVE_VERSION_ONLY_STRING`).
pub const ARCHIVE_VERSION_ONLY_STRING: &str = "3.8.12";

/// Library name and version string (`ARCHIVE_VERSION_STRING`).
pub const ARCHIVE_VERSION_STRING: &str = "libarchive 3.8.12";

/// Detailed library and pure-Rust backend version summary (`archive_version_details`).
pub const ARCHIVE_VERSION_DETAILS: &str = concat!(
    "libarchive 3.8.12",
    " zlib/miniz_oxide",
    " liblzma/lzma-rust2",
    " bz2lib/bzip2-rs",
    " liblz4/lz4_flex",
    " libzstd/ruzstd",
    " libb2/bundled",
);

/// Return the numeric libarchive version (`archive_version_number()`).
#[inline]
pub const fn archive_version_number() -> i32 {
    ARCHIVE_VERSION_NUMBER as i32
}

/// Return `"libarchive 3.8.12"` (`archive_version_string()`).
#[inline]
pub const fn archive_version_string() -> &'static str {
    ARCHIVE_VERSION_STRING
}

/// Return detailed version string including pure-Rust backends (`archive_version_details()`).
#[inline]
pub const fn archive_version_details() -> &'static str {
    ARCHIVE_VERSION_DETAILS
}

/// Pure-Rust zlib/deflate backend identifier (`archive_zlib_version()`).
#[inline]
pub const fn archive_zlib_version() -> Option<&'static str> {
    Some("miniz_oxide")
}

/// Pure-Rust LZMA/XZ backend identifier (`archive_liblzma_version()`).
#[inline]
pub const fn archive_liblzma_version() -> Option<&'static str> {
    Some("lzma-rust2")
}

/// Pure-Rust bzip2 backend identifier (`archive_bzlib_version()`).
#[inline]
pub const fn archive_bzlib_version() -> Option<&'static str> {
    Some("bzip2-rs")
}

/// Pure-Rust LZ4 backend identifier (`archive_liblz4_version()`).
#[inline]
pub const fn archive_liblz4_version() -> Option<&'static str> {
    Some("lz4_flex")
}

/// Pure-Rust zstd backend identifier (`archive_libzstd_version()`).
#[inline]
pub const fn archive_libzstd_version() -> Option<&'static str> {
    Some("ruzstd")
}

/// LZO2 native library version (`None`; LZO is handled in pure Rust without C liblzo2).
#[inline]
pub const fn archive_liblzo2_version() -> Option<&'static str> {
    None
}

/// Expat native library version (`None`; XML is handled in pure Rust via `quick-xml`).
#[inline]
pub const fn archive_libexpat_version() -> Option<&'static str> {
    None
}

/// BSD XML native library version (`None`).
#[inline]
pub const fn archive_libbsdxml_version() -> Option<&'static str> {
    None
}

/// libxml2 native library version (`None`).
#[inline]
pub const fn archive_libxml2_version() -> Option<&'static str> {
    None
}

/// Windows XmlLite version (`None`).
#[inline]
pub const fn archive_xmllite_version() -> Option<&'static str> {
    None
}

/// mbedTLS native library version (`None`; crypto is pure Rust).
#[inline]
pub const fn archive_mbedtls_version() -> Option<&'static str> {
    None
}

/// Nettle native library version (`None`).
#[inline]
pub const fn archive_nettle_version() -> Option<&'static str> {
    None
}

/// OpenSSL native library version (`None`).
#[inline]
pub const fn archive_openssl_version() -> Option<&'static str> {
    None
}

/// libmd native library version (`None`).
#[inline]
pub const fn archive_libmd_version() -> Option<&'static str> {
    None
}

/// Apple CommonCrypto native library version (`None`).
#[inline]
pub const fn archive_commoncrypto_version() -> Option<&'static str> {
    None
}

/// Windows CNG native library version (`None`).
#[inline]
pub const fn archive_cng_version() -> Option<&'static str> {
    None
}

/// Deprecated Windows CryptoAPI version (`None`, matching `archive_version_details.c`).
#[inline]
pub const fn archive_wincrypt_version() -> Option<&'static str> {
    None
}

/// librichacl native library version (`None`).
#[inline]
pub const fn archive_librichacl_version() -> Option<&'static str> {
    None
}

/// libacl native library version (`None`).
#[inline]
pub const fn archive_libacl_version() -> Option<&'static str> {
    None
}

/// libattr native library version (`None`).
#[inline]
pub const fn archive_libattr_version() -> Option<&'static str> {
    None
}

/// libiconv native library version (`None`; charsets are pure Rust via `encoding_rs`).
#[inline]
pub const fn archive_libiconv_version() -> Option<&'static str> {
    None
}

/// libpcre native library version (`None`; regex is pure Rust via `regex`).
#[inline]
pub const fn archive_libpcre_version() -> Option<&'static str> {
    None
}

/// libpcre2 native library version (`None`).
#[inline]
pub const fn archive_libpcre2_version() -> Option<&'static str> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_constants_match_3_8_12() {
        assert_eq!(ARCHIVE_VERSION_NUMBER, 3_008_012);
        assert_eq!(archive_version_number(), 3_008_012);
        assert_eq!(ARCHIVE_VERSION_ONLY_STRING, "3.8.12");
        assert_eq!(archive_version_string(), "libarchive 3.8.12");
        assert!(archive_version_details().starts_with("libarchive 3.8.12 "));
        assert!(archive_version_details().contains("libb2/bundled"));
    }

    #[test]
    fn backend_version_accessors_reflect_pure_rust_stack() {
        assert!(archive_zlib_version().is_some());
        assert!(archive_liblzma_version().is_some());
        assert!(archive_bzlib_version().is_some());
        assert!(archive_liblz4_version().is_some());
        assert!(archive_libzstd_version().is_some());

        assert!(archive_openssl_version().is_none());
        assert!(archive_libxml2_version().is_none());
        assert!(archive_libiconv_version().is_none());
        assert!(archive_wincrypt_version().is_none());
    }
}
