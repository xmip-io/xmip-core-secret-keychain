# xmip-core-secret-keychain

The macOS keychain as the key home's store (ADR-0063 clause 4). A technology
of [xmip-core-secret](https://github.com/xmip-io/xmip-core-secret).

A key-encryption key is thirty-two random bytes kept as a generic password
item of the Service Identity's keychain: the service is the one
`Keychain::new` is given (`Xmip` by convention), the account is the key's
name. The keychain encrypts it and hands it only to the identity that owns
it. An existing item is never replaced.

`Keychain` is a `secret::KekHolder`; `secret::Held::new(Keychain::new("Xmip"))`
is the `KeyStore`. The Security framework is reached through the
`security-framework` crate, whose safe functions hold the foreign function
interface, so this crate keeps `unsafe_code = "forbid"`. On other platforms
the crate is empty.

## Verification

Its tests — a key wraps and unwraps through the keychain, a missing key is
refused — run on macOS alone; on Windows and Linux the crate builds as the
empty crate it is there. The workflow is manual-only and calls the versioned
shared workflow at `xmip-io/.github@v1`.
