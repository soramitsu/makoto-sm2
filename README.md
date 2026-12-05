# SM2 public signature verification for Makoto

This Apache-2.0 Kamotsu library verifies Iroha’s fixed-width SM2 signatures using the identity embedded in the canonical public key. It checks the UTF-8 distinguishing identifier, uncompressed curveSM2 point, signature scalars and projective verification equation. SM3 hashes the identifier, curve parameters, coordinates and message as specified by the signing domain. The package processes public inputs only. Field elements are four 64-bit words in Montgomery form; since p = -1 modulo 2^64, each Montgomery round's multiplier is the low word itself. Points use Jacobian coordinates with the a = -3 doubling (dbl-2001-b). Verification computes [s]G + [t]Q by interleaving a width-8 NAF over precomputed odd multiples of G with a width-5 NAF over odd multiples of Q, and compares X with (r - e) Z^2 instead of inverting Z. [`conformance/gen_tables.py`](conformance/gen_tables.py) generates the constants and the generator table; `--check` compares them with the source. The word helpers, NAF recoding and point formulas follow the [Makoto secp256k1 library](https://github.com/soramitsu/makoto-k256).

Run `kamotsu --package . test --native` for the bounded key and identity cases. To compare the checked native verifier with a matching SM-enabled Rust Iroha build, run the following.

```sh
python3 conformance/compare.py --kamotsu /path/to/kamotsu --iroha-crypto-rlib /path/to/libiroha_crypto.rlib
```

All 239 public-key, identity-hash and signature records matched the Rust implementation, including 32 valid signatures, corrupted signatures, empty and maximum-length identities, Unicode and malformed keys. A complete curve verification exceeds the reference interpreter’s ten-million-step limit. The package tests for key parsing, identity hashing and malformed scalars run on both backends.
