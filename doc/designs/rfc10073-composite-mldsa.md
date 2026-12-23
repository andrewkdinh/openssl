RFC 10073 composite ML-DSA internal API
========================================

[`prov/rfc10073_sig.h`](../../providers/common/include/prov/rfc10073_sig.h)
declares the shared provider interface for composite signatures. The core
is built into `libdefault.a` and `libfips.a` through `$FIPSCOMMON` in
`providers/common/build.info`. It supports the six ML-DSA profiles in
[RFC 10073 Section 10.4][profiles].

Provider and core responsibilities
----------------------------------

- Provider setup selects a profile by NID and fetches its components with the
  caller's library context and property query. Operations reuse those fetches.
  Each key owns its component keys and can outlive the prepared algorithms.
  RSA and ECDSA signature initialization still look up digests by name.
  Revisit these lookups during provider wiring.
- Profile getters expose the pre-hash digest name and buffer sizes. The caller
  fetches that digest and pre-hashes the message. The core builds M' and signs
  it with both components, using the profile label as the ML-DSA context.
  Verification requires both signatures to pass. Both operations reject a key
  whose profile differs from the prepared algorithms.
  [RFC 10073 Sections 2 and 3][operations]
- The core handles raw keys and signatures, including the 32-byte ML-DSA
  seed in private keys and the component DER encodings. Provider adapters
  handle the outer ASN.1 and PEM formats. [RFC 10073 Section 4][formats]

The [internal test recipe][tests] exercises Appendix D message preparation
and Appendix E keys and signatures for all six profiles. Provider registration,
FIPS fetch routing, self-tests and approved-service indicators are follow-up work.

[operations]: https://datatracker.ietf.org/doc/html/rfc10073#section-2
[formats]: https://datatracker.ietf.org/doc/html/rfc10073#section-4
[profiles]: https://datatracker.ietf.org/doc/html/rfc10073#section-10.4
[tests]: ../../test/recipes/03-test_internal_rfc10073.t
