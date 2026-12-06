# xmip-core-secret-keychain

The macOS keychain as the key home's store (ADR-0063 clause 4). A technology
of [xmip-core-secret](https://github.com/xmip-io/xmip-core-secret).

A node takes it where its `[store]` names it, `key_store =
"xmip-core-secret-keychain"`, and runs inside its owner's login session. A
node's default on macOS is the private file, as on every Unix: a node
started as a launchd daemon or over ssh has no login session, and the
keychain does not open to it (ADR-0063, amendment 2026-12-06).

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
empty crate it is there. Run on the macOS 15 test computer over ssh
(2026-12-06), where nobody is logged in at the screen and the login keychain
is locked, the keychain refuses a key's making with
`errSecInteractionNotAllowed`, which this crate says in words, *keychain:
locked; the login keychain opens only when its owner logs in at this Mac's
screen, and a process started over ssh or as a launchd daemon has no login
session*. Each test asks first whether the keychain keeps a key
(`KeyStore::reached`) and, refused so, says SKIPPED in those words; the
round trips themselves wait for a run inside a login session (open problem
226). The workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
