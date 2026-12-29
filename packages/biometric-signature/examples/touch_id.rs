use biometric_signature::{verify, BiometricSignature, Error};

fn main() -> Result<(), Error> {
    let key = BiometricSignature::new(&format!("demo-{}", std::process::id()))?;
    key.check_availability()?;
    println!("Biometric authentication available");
    if std::env::args().nth(1).as_deref() != Some("--sign") {
        return Ok(());
    }
    let public = key.create_keys()?;
    let result = (|| {
        assert_eq!(key.public_key()?, public);
        assert_eq!(key.create_keys(), Err(Error::AlreadyExists));
        let message = b"Rust biometric signature demo";
        let signature = key.sign(message, "Sign a test message")?;
        Ok(verify(&public, message, &signature)? && !verify(&public, b"modified", &signature)?)
    })();
    key.delete_keys()?;
    assert!(result?);
    assert_eq!(key.public_key(), Err(Error::NotFound));
    println!("Verified signature and deleted test key");
    Ok(())
}
