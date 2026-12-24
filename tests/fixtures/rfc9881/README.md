# RFC 9881 fixtures

The example private keys of [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html), appendix C: the PEM forms of
the ML-DSA-PrivateKey CHOICE of section 6, which `AKPKey::loadFromPEM()` reads.

| File | Section | ML-DSA-PrivateKey |
|---|---|---|
| `ml-dsa-{44,65,87}-seed.pem` | C.1.x.1 | `seed [0]` |
| `ml-dsa-{44,65,87}-expanded-key.pem` | C.1.x.2 | `expandedKey` |
| `ml-dsa-{44,65,87}-both.pem` | C.1.x.3 | `both`, a SEQUENCE of the seed and the expanded key |
| `inconsistent-both.pem` | C.4, first example | `both`, whose expanded key is not the one its seed expands to |
| `inconsistent-expanded-key-tr.pem` | C.4, second example | `expandedKey`, whose `tr` does not match its public key |
| `inconsistent-expanded-key-t0.pem` | C.4, third example | `expandedKey`, whose `t0` does not match `s1` and `s2` |

All the keys of C.1 come from the seed `000102…1e1f`.

| | |
|---|---|
| Source | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.txt), Appendix C (October 2025) |
| Extractor | [`extract.py`](extract.py): `python3 extract.py rfc9881.txt` |
| Produced on | 2026-12-06 |

Checked independently with the OpenSSL 3.5.5 command line before use:

- for each parameter set, the three files give the same public key (`openssl pkey -pubout`);
- `openssl genpkey -algorithm ML-DSA-44 -pkeyopt hexseed:000102…1e1f` writes `ml-dsa-44-both.pem` byte for byte: the
  `both` form is OpenSSL's default output. With `-provparam ml-dsa.output_formats=seed-only` and `priv-only`, it writes
  the seed and the expanded-key files. The same holds for ML-DSA-65 and ML-DSA-87;
- `openssl pkey` refuses the three C.4 keys: "explicit ML-DSA-44 private key does not match seed" for the first one,
  "ML-DSA-44 private key does not match its pubkey part" for the other two.

`openssl-prefer-expanded-key.cnf` is an OpenSSL configuration that sets `ml-dsa.prefer_seed = no` on the default
provider: OpenSSL then loads the expanded key of a `both` key without comparing it with the seed, and accepts
`inconsistent-both.pem`. `AKPKeyTest` runs a PHP process with it.
