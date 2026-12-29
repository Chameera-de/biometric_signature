# biometric-signature

Experimental Rust crate for macOS 12+ with Xcode command line tools. The default
feature builds a small Swift bridge using CryptoKit, Security and LocalAuthentication.
Other platforms and builds without default features return `Error::Unsupported`
for native operations. There is no software signing fallback.

## Local dependency

```toml
[dependencies]
biometric-signature = { path = "packages/biometric-signature" }
```

Adjust the path relative to the consuming Cargo.toml. Call the blocking API
on a worker thread so that the app's UI can handle authentication prompts.

```rust
use biometric_signature::{BiometricSignature, Error, verify};

fn demo(challenge: &[u8]) -> Result<bool, Error> {
    let key = BiometricSignature::new("device_login")?;
    key.check_availability()?;
    let public = key.create_keys()?; // One-time registration
    let signature = key.sign(challenge, "Confirm sign-in")?;
    verify(&public, challenge, &signature)
}
```

For subsequent requests use the same alias and skip creation. Duplicate
creation returns `AlreadyExists`. Register the public key with the verifier
and check signatures against that registered key. The example only verifies
locally. Use `public_key()` to read the key and `delete_keys()` to remove its
Keychain record.

## Key storage and formats

The Swift bridge requests a Secure Enclave P-256 signing key with
`privateKeyUsage` and `biometryCurrentSet`. It stores CryptoKit's opaque key
representation in the data protection Keychain under service
`biometric-signature.rust.p256.v1`. Changes to enrolled biometrics can
require re-registration. Flutter keys are separate.

- Payloads are original message bytes, 1 byte through 16 MiB. CryptoKit uses SHA-256.
- Public keys are 65-byte uncompressed X9.63 points. Signatures are 64-byte
  big-endian r || s. DER conversion is outside this API.
- Aliases allow up to 128 UTF-8 bytes. Dots, path separators, controls and
  whitespace-only names are rejected. Prompt text allows 512 UTF-16 units.

## Checks

```sh
cargo test
cargo test --no-default-features
cargo run --example touch_id
```

The last command only checks biometric availability. It does not check Keychain
entitlements. The interactive lifecycle test requires enrolled Touch ID and a
signed executable with a provisioned Keychain access group. An ad hoc Cargo
binary may return `MissingEntitlement`. Build with `cargo build --example touch_id`,
sign the resulting executable with your development identity and appropriate
entitlements, then run `target/debug/examples/touch_id --sign`. It creates a
temporary alias, checks duplicate handling, prompts for a signature, verifies
the message and a modified message, and deletes the record on normal completion.

The hardware lifecycle still needs validation in a signed host before release.
