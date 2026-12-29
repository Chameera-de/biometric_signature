//! Blocking biometric signing. Run key operations on a worker thread.
//! See the README for macOS signing and entitlement requirements.
use std::ffi::CString;

pub type PublicKey = [u8; 65];
pub type Signature = [u8; 64];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    Unsupported,
    Unavailable,
    AlreadyExists,
    NotFound,
    AuthenticationFailed,
    MissingEntitlement,
    Native(i32),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Biometric operation failed ({self:?})")
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

fn validate_message(msg: &[u8]) -> Result<()> {
    if msg.is_empty() || msg.len() > 16 * 1024 * 1024 {
        Err(Error::InvalidInput)
    } else {
        Ok(())
    }
}
fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
}

/// A named key in the calling application's Keychain access group.
#[derive(Debug)]
pub struct BiometricSignature {
    alias: CString,
}

impl BiometricSignature {
    pub fn new(alias: &str) -> Result<Self> {
        if alias.len() > 128
            || alias.trim().is_empty()
            || alias.contains(['.', '/', '\\'])
            || alias.chars().any(unsafe_char)
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            alias: CString::new(alias).map_err(|_| Error::InvalidInput)?,
        })
    }
    /// Checks hardware and biometric availability without creating a key.
    pub fn check_availability(&self) -> Result<()> {
        self.call(0, "", &[], &mut [0; 129])
    }
    /// Creates a fresh key. Existing aliases are never replaced.
    pub fn create_keys(&self) -> Result<PublicKey> {
        self.read_public(1)
    }
    pub fn public_key(&self) -> Result<PublicKey> {
        self.read_public(2)
    }
    fn read_public(&self, op: i32) -> Result<PublicKey> {
        let mut buf = [0; 129];
        self.call(op, "", &[], &mut buf)?;
        Ok(buf[..65].try_into().unwrap())
    }
    /// Signs the original message with ECDSA/SHA-256, returning raw r || s.
    pub fn sign(&self, msg: &[u8], reason: &str) -> Result<Signature> {
        validate_message(msg)?;
        if reason.encode_utf16().count() > 512
            || reason.trim().is_empty()
            || reason.chars().any(unsafe_char)
        {
            return Err(Error::InvalidInput);
        }
        let mut buf = [0; 129];
        self.call(3, reason, msg, &mut buf)?;
        Ok(buf[..64].try_into().unwrap())
    }
    /// Deletes the named Keychain record. A missing alias returns NotFound.
    pub fn delete_keys(&self) -> Result<()> {
        self.call(4, "", &[], &mut [0; 129])
    }

    #[cfg(all(target_os = "macos", feature = "native"))]
    fn call(&self, op: i32, reason: &str, msg: &[u8], buf: &mut [u8; 129]) -> Result<()> {
        use std::ffi::c_char;
        extern "C" {
            fn bs_keys_v1(
                op: i32,
                alias: *const c_char,
                reason: *const c_char,
                input: *const u8,
                count: usize,
                output: *mut u8,
            ) -> i32;
        }
        let prompt = CString::new(reason).map_err(|_| Error::InvalidInput)?;
        // SAFETY: Swift uses the pointers synchronously, reads msg.len() bytes,
        // and accesses at most 65 + 64 bytes of the exclusive scratch buffer.
        let code = unsafe {
            bs_keys_v1(
                op,
                self.alias.as_ptr(),
                prompt.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                buf.as_mut_ptr(),
            )
        };
        Err(match code {
            0 => return Ok(()),
            -1 => Error::Unavailable,
            -25299 => Error::AlreadyExists,
            -25300 => Error::NotFound,
            -128 | -25293 => Error::AuthenticationFailed,
            -34018 => Error::MissingEntitlement,
            n => Error::Native(n),
        })
    }
    #[cfg(not(all(target_os = "macos", feature = "native")))]
    fn call(&self, _: i32, _: &str, _: &[u8], _: &mut [u8; 129]) -> Result<()> {
        let _ = &self.alias;
        Err(Error::Unsupported)
    }
}

/// Verifies a raw P-256 signature against an uncompressed X9.63 public key.
pub fn verify(key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<bool> {
    validate_message(msg)?;
    let mut buf = [0; 129];
    buf[..65].copy_from_slice(key);
    buf[65..].copy_from_slice(sig);
    match BiometricSignature::new("verify")?.call(5, "", msg, &mut buf) {
        Ok(()) => Ok(true),
        Err(Error::Native(-3)) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases() {
        for alias in [
            "",
            " ",
            "a.b",
            "a/b",
            "a\\b",
            "a\0",
            "\u{202e}x",
            &"é".repeat(65),
        ] {
            assert!(matches!(
                BiometricSignature::new(alias),
                Err(Error::InvalidInput)
            ));
        }
        assert!(BiometricSignature::new(&"é".repeat(64)).is_ok());
    }
    #[test]
    fn invalid_requests() {
        let k = BiometricSignature::new("test").unwrap();
        for reason in ["", "a\nb", "a\0", &"😀".repeat(257)] {
            assert_eq!(k.sign(b"a", reason), Err(Error::InvalidInput));
        }
        assert_eq!(k.sign(&[], "test"), Err(Error::InvalidInput));
        assert_eq!(k.sign(&vec![0; 16777217], "test"), Err(Error::InvalidInput));
    }
    #[cfg(not(all(target_os = "macos", feature = "native")))]
    #[test]
    fn no_fallback() {
        assert_eq!(
            BiometricSignature::new("test").unwrap().create_keys(),
            Err(Error::Unsupported)
        );
    }
    #[cfg(all(target_os = "macos", feature = "native"))]
    #[test]
    fn rfc6979_p256_sha256() {
        fn hex<const N: usize>(s: &str) -> [u8; N] {
            assert_eq!(s.len(), 2 * N);
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        }
        let key=hex("0460FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB67903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
        let sig=hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
        assert_eq!(verify(&key, b"sample", &sig), Ok(true));
        assert_eq!(verify(&key, b"changed", &sig), Ok(false));
    }
}
