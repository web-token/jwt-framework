# Experimental SLH-DSA signatures

The experimental algorithms `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`
implement draft-ietf-cose-sphincs-plus-11. Both sign the message directly
with an empty context. Names and key representations may change with the draft.

## Backend

On 64-bit PHP, install the optional backend with

```sh
composer require "paragonie/pqcrypto_compat:^0.4|^1"
```

The backend uses ext-pqcrypto when available and otherwise runs in PHP.
OpenSSL 3.5 is optional. The Symfony bundle registers both aliases when
`isSupported()` detects the backend's SLH-DSA methods.

## Usage

```php
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Signature\JWSBuilder;
use Jose\Component\Signature\JWSVerifier;
use Jose\Experimental\KeyManagement\SLHDSAKey;
use Jose\Experimental\Signature\SLHDSASHA2128s;

$algorithm = new SLHDSASHA2128s(); // Or SLHDSASHAKE128s.
$key = SLHDSAKey::generate($algorithm->name(), ['kid' => 'signing-key']);
$manager = new AlgorithmManager([$algorithm]);
$jws = (new JWSBuilder($manager))->withPayload('message')
    ->addSignature($key, ['alg' => $algorithm->name()])->build();
$result = (new JWSVerifier($manager))->verify($jws, $key->toPublic(), 0);
assert($result->isVerified());
```

Keys require `kty: AKP` and the exact `alg`. The base64url-encoded `pub`
holds 32 bytes (`PK.seed || PK.root`). The optional `priv` holds the full
64-byte private key (`SK.seed || SK.prf || PK.seed || PK.root`).

Use `SLHDSAKey::fromPrivateKey($algorithmName, $privateKeyBytes)` for raw
private keys and `new JWK($values)` for public JWKs. Validation checks the
algorithm, type, lengths, and embedded public key. It does not regenerate the
root. PEM and certificate import are unsupported.

`JWK::toPublic()` removes `priv`. The SHA-256 thumbprint covers the canonical
`alg`, `kty`, and `pub` members. All three standard JWS serializers work.

Both parameter sets provide NIST category 1 security. Signatures are 7,856
bytes (10,475 base64url characters), and signing with the small parameter sets
is expensive, especially in pure PHP. Prefer these algorithms for long-lived
statements or offline signing where hash-based algorithm diversity matters;
measure throughput and transport limits before using them for access tokens.
Enable opcache and JIT for the PHP fallback. The backend documents that it
has not been independently audited; assess that limitation before deployment.

## Tests

The root development dependencies install an SLH-DSA-capable backend.
Run the signature, key, and bundle tests with the project's PHPUnit config:

```sh
php vendor/bin/phpunit -c .ci-tools/phpunit.xml.dist --filter SLHDSA
```

OpenSSL-generated fixtures using the published draft keys test verification
independently of local round trips.
The bundle tests also compile the container with the optional backend hidden.
