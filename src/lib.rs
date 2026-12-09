#![forbid(unsafe_code)]

//! The macOS keychain as the key home's store (ADR-0063 clause 4).
//!
//! A key-encryption key is thirty-two random bytes kept as a generic
//! password item of the Service Identity's keychain: the service is the one
//! [`Keychain::new`] is given, `Xmip` by convention, and the account is the
//! key's name. The keychain encrypts it and hands it only to the identity
//! that owns it.
//!
//! [`Keychain`] is a [`secret::KekHolder`]; wrap it in [`secret::Held`] for a
//! [`secret::KeyStore`]. macOS only: on any other platform this crate is
//! empty.
//!
//! Built and checked for macOS targets only where a macOS toolchain is at
//! hand; the estate's machines run Windows and Linux, so its tests have
//! not run there (README).

#[cfg(target_os = "macos")]
use secret::{KekHolder, KekName, SecretError, Store};
#[cfg(target_os = "macos")]
use security_framework::passwords::{get_generic_password, set_generic_password};
#[cfg(target_os = "macos")]
use zeroize::Zeroizing;

/// `errSecItemNotFound`: the keychain has no such item.
#[cfg(target_os = "macos")]
const ITEM_NOT_FOUND: i32 = -25300;

/// `errSecInteractionNotAllowed`: the keychain is locked, and nobody may be
/// asked to unlock it.
#[cfg(target_os = "macos")]
const INTERACTION_NOT_ALLOWED: i32 = -25308;

/// The keychain's refusal in words an operator acts on: a locked keychain
/// is said to be locked, and why it is (open problem 226).
#[cfg(target_os = "macos")]
fn refused(error: security_framework::base::Error) -> SecretError {
    if error.code() == INTERACTION_NOT_ALLOWED {
        return SecretError::store(format!(
            "keychain: locked; the login keychain opens only when its owner logs in at this \
             Mac's screen, and a process started over ssh or as a launchd daemon has no \
             login session ({error})"
        ));
    }
    SecretError::store(format!("keychain: {error}"))
}

/// Key-encryption keys as generic password items under one service.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct Keychain {
    service: String,
}

#[cfg(target_os = "macos")]
impl Keychain {
    /// A store keeping its keys as items of `service` in the keychain of
    /// the identity this process runs as.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

#[cfg(target_os = "macos")]
impl KekHolder for Keychain {
    fn store(&self) -> Store {
        Store {
            technology: "keychain",
            place: format!("service {}", self.service),
        }
    }

    fn read(&self, name: &KekName) -> Result<Option<Zeroizing<Vec<u8>>>, SecretError> {
        match get_generic_password(&self.service, name.as_str()) {
            Ok(key) => Ok(Some(Zeroizing::new(key))),
            Err(error) if error.code() == ITEM_NOT_FOUND => Ok(None),
            Err(error) => Err(refused(error)),
        }
    }

    fn create(&self, name: &KekName, material: &[u8]) -> Result<(), SecretError> {
        // set_generic_password replaces an item that exists, so the check
        // is made first: a key already there is never replaced (KekHolder).
        if self.read(name)?.is_some() {
            return Err(SecretError::store(format!(
                "keychain: '{name}' exists in service {}",
                self.service
            )));
        }
        set_generic_password(&self.service, name.as_str(), material).map_err(refused)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use secret::{DataKey, Held, KeyStore};
    use std::assert_matches;

    use security_framework::passwords::delete_generic_password;

    /// The service the tests keep their keys under, apart from a node's.
    const SERVICE: &str = "Xmip test";

    fn name(text: &str) -> KekName {
        KekName::new(&format!("{text}-{}", std::process::id()))
            .expect("the key's name should be valid")
    }

    /// The test's key `kek` taken out of the keychain again, where it is
    /// there.
    fn removed(kek: &KekName) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a key the test never made is not there to remove"
        )]
        let _ = delete_generic_password(SERVICE, kek.as_str());
    }

    /// Whether the keychain keeps a key for this process, the key `probe`
    /// made and taken away again: over ssh, or under launchd, nobody is
    /// logged in at the screen and it is locked, which is said in words; the
    /// round trips then wait for a login there (open problem 226).
    fn open(store: &Held<Keychain>, probe: &str) -> bool {
        let kek = name(probe);
        let reached = store.reached(&kek);
        removed(&kek);
        match reached {
            Ok(()) => true,
            Err(SecretError::Store { reason }) if reason.starts_with("keychain: locked; ") => {
                assert!(reason.contains("logs in at this Mac's screen"), "{reason}");
                eprintln!("SKIPPED: the keychain's round trip, {reason}");
                false
            }
            Err(other) => panic!("the keychain refused: {other}"),
        }
    }

    #[test]
    fn a_key_wraps_and_unwraps_through_the_keychain() {
        let store = Held::new(Keychain::new(SERVICE));
        if !open(&store, "reached-round") {
            return;
        }
        let kek = name("round");
        let key = DataKey::generate();
        let wrapped = store.wrap(&kek, &key).expect("the key should be wrapped");
        let back = store.unwrap(&kek, &wrapped);
        removed(&kek);
        let sealed = key
            .seal(b"a", b"payload")
            .expect("the text should be sealed");
        let opened = back
            .expect("the wrapped key should unwrap")
            .open(b"a", &sealed)
            .expect("the sealed text should open");
        assert_eq!(opened, b"payload");
    }

    #[test]
    fn a_missing_key_is_refused_by_name() {
        let store = Held::new(Keychain::new(SERVICE));
        if !open(&store, "reached-absent") {
            return;
        }
        assert_matches!(
            store.unwrap(&name("absent"), &[0; 60]),
            Err(SecretError::MissingKek { .. })
        );
    }
}
