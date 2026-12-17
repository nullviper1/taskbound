# Attribution

Adapted from [nullviper1/nhi-sentinel-core, revision 478a491](https://github.com/nullviper1/nhi-sentinel-core/tree/478a49112e3c78a320293b2870eb72f01891142f) under the included MIT [license](LICENSE). The original copyright and grant are preserved.

- `app/crypto.py` adapts the nonce generator, digest helper and Ed25519 proof verifier. It adds canonical PEM parsing, key thumbprints and a signed intent envelope.
- `app/store.py` adapts the serialized SQLite transaction, one-time challenge and append-only audit patterns in the upstream `app/db.py`. It adds separate databases, key generations, policy epochs, structured traces and atomic synthetic receipts.

The independent verifier, compact Ed25519 access token profile, online status protocol and separate holder proofs are specific to Taskbound. Existing identity stores are not migrated.
