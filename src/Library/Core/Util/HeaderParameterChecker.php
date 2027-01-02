<?php

declare(strict_types=1);

namespace Jose\Component\Core\Util;

use Jose\Component\Core\Exception\InvalidHeaderParameterException;
use Jose\Component\Core\Exception\LogicException;
use function array_is_list;
use function array_key_exists;
use function count;
use function implode;
use function is_array;
use function is_string;
use function sprintf;

/**
 * Checks the header parameters of a token against each other.
 *
 * @internal
 */
final class HeaderParameterChecker
{
    /**
     * The header parameters defined by RFC 7515, for any token.
     */
    private const SPECIFICATION_HEADER_PARAMETERS = [
        'alg',
        'jku',
        'jwk',
        'kid',
        'x5u',
        'x5c',
        'x5t',
        'x5t#S256',
        'typ',
        'cty',
        'crit',
    ];

    /**
     * The header parameters RFC 7516 and RFC 7518 add for the encrypted tokens.
     */
    private const ENCRYPTION_HEADER_PARAMETERS = ['enc', 'zip', 'epk', 'apu', 'apv', 'iv', 'tag', 'p2s', 'p2c'];

    /**
     * Ensures the two given headers do not share any parameter.
     *
     * The protected, unprotected and per-recipient headers of a token are merged into a single JOSE header, hence a
     * parameter set in more than one of them is rejected: see RFC 7515 section 7.2.1 and RFC 7516 section 7.2.1.
     *
     * @param array<array-key, mixed> $header1
     * @param array<array-key, mixed> $header2
     */
    public static function checkDuplicates(array $header1, array $header2): void
    {
        $inter = array_intersect_key($header1, $header2);
        if (count($inter) !== 0) {
            throw new InvalidHeaderParameterException(sprintf(
                'The header contains duplicated entries: %s.',
                implode(', ', array_keys($inter))
            ));
        }
    }

    /**
     * The list names the extensions used by the token, with the constraints RFC 7515 section 4.1.11 and RFC 7516
     * section 4.1.13 put on the producers.
     *
     * @param array<array-key, mixed> $protectedHeader
     * @param array<array-key, mixed> $header
     */
    public static function checkCriticalHeader(
        array $protectedHeader,
        array $header,
        bool $isEncrypted = false
    ): void {
        if (array_key_exists('crit', $header)) {
            throw new LogicException('The header parameter "crit" must be protected.');
        }
        if (! array_key_exists('crit', $protectedHeader)) {
            return;
        }
        $crit = $protectedHeader['crit'];
        if (! is_array($crit) || ! array_is_list($crit) || $crit !== array_filter($crit, is_string(...))) {
            throw new LogicException('The protected header parameter "crit" must be a list of header parameters.');
        }
        if ($crit === []) {
            throw new LogicException('The protected header parameter "crit" must not be an empty list.');
        }
        if ($crit !== array_unique($crit)) {
            throw new LogicException(
                'The protected header parameter "crit" must not contain duplicated header parameters.'
            );
        }
        $specified = array_intersect($crit, self::getSpecificationHeaderParameters($isEncrypted));
        if ($specified !== []) {
            throw new LogicException(sprintf(
                'The protected header parameter "crit" must only list extensions, but it contains header parameters defined by the specification: %s.',
                implode(', ', $specified)
            ));
        }
        $missing = array_filter(
            $crit,
            static fn (string $name): bool => ! array_key_exists($name, $protectedHeader) && ! array_key_exists(
                $name,
                $header
            )
        );
        if ($missing !== []) {
            throw new LogicException(sprintf(
                'The protected header parameter "crit" contains header parameters that are not in the header: %s.',
                implode(', ', $missing)
            ));
        }
    }

    /**
     * Returns the header parameters a token cannot declare as critical, because its specification defines them.
     *
     * @return list<string>
     */
    public static function getSpecificationHeaderParameters(bool $isEncrypted): array
    {
        return [
            ...self::SPECIFICATION_HEADER_PARAMETERS,
            ...($isEncrypted ? self::ENCRYPTION_HEADER_PARAMETERS : []),
        ];
    }
}
