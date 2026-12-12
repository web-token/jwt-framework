# SLH-DSA interoperability fixtures

`openssl.json` uses the private JWKs published in Appendix B.1 of
[draft-ietf-cose-sphincs-plus-11](https://www.ietf.org/archive/id/draft-ietf-cose-sphincs-plus-11.html)
(19 November 2026), with RFC 8792 wrapping removed. `message` and `signature`
are hexadecimal. Signatures cover the UTF-8 string `SLH-DSA interoperability`.

Signatures were generated and verified independently using PHP 8.6.0 linked
to OpenSSL 4.0.3, with digest 0 (pure SLH-DSA, empty context), on 8 December
2026. Run `generate-openssl.php` on PHP >= 8.4 with OpenSSL >= 3.5 to regenerate
them. Signatures are randomized, so regenerated signature bytes can differ.
The test suite verifies these signatures through pqcrypto_compat and also
signs JWS tokens locally. The key encodings use RFC 9909.

The draft's Appendix B.2 COSE signatures did not verify over the corresponding
Sig_structure with either backend during this work; they are not used as
positive test vectors. No workaround changes the required empty-context
pure-mode behavior.

The draft's example keys are copyright (c) 2026 IETF Trust and the persons
identified as the document authors. The source document's copyright and license
provisions apply; see https://trustee.ietf.org/license-info. Code components
are subject to the Revised BSD License described in Section 4.e of the Trust
Legal Provisions.
