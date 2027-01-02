<?php

declare(strict_types=1);

namespace Jose\Component\Checker;

use Jose\Component\Core\Exception\InvalidArgumentException;
use Jose\Component\Core\JWT;
use Jose\Component\Core\Util\HeaderParameterChecker;
use Jose\Component\Core\Util\InheritanceChecker;
use Jose\Component\Encryption\JWE;
use function array_key_exists;
use function count;
use function get_debug_type;
use function is_array;
use function is_string;
use function sprintf;
use function trigger_deprecation;

/**
 * This class is a factory to create Header Checker Managers.
 *
 * It allows to add header parameter checkers and token type supports.
 * The factory is responsible to create a Header Checker Manager with the header parameter checkers found based
 *
 * The checkers and the token type supports are fixed at construction time: a manager expresses a policy that no
 * consumer is allowed to widen afterwards. It holds one checker per header parameter, so the rules of a header
 * parameter belong in a single checker.
 *
 * @final The class will be final in 5.0.0: implement HeaderCheckerManagerInterface and decorate the service instead
 * of extending it.
 */
class HeaderCheckerManager implements HeaderCheckerManagerInterface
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
     * @var array<string, HeaderChecker>
     */
    private readonly array $checkers;

    /**
     * @var TokenTypeSupport[]
     */
    private readonly array $tokenTypes;

    /**
     * @param HeaderChecker[] $checkers
     * @param TokenTypeSupport[] $tokenTypes
     */
    public function __construct(iterable $checkers, iterable $tokenTypes)
    {
        InheritanceChecker::warnIfExtended(static::class, self::class, HeaderCheckerManagerInterface::class);
        $indexedCheckers = [];
        foreach ($checkers as $checker) {
            $headerParameter = $checker->supportedHeader();
            if (isset($indexedCheckers[$headerParameter]) && $indexedCheckers[$headerParameter] !== $checker) {
                trigger_deprecation(
                    'web-token/jwt-library',
                    '4.3.0',
                    'Building a header checker manager with more than one checker of the header parameter "%s" is deprecated and will not be possible in 5.0.0: only the last one is kept, so "%s" replaces "%s", which never runs. Combine the rules of a header parameter in a single checker.',
                    $headerParameter,
                    get_debug_type($checker),
                    get_debug_type($indexedCheckers[$headerParameter])
                );
            }
            $indexedCheckers[$headerParameter] = $checker;
        }
        $this->checkers = $indexedCheckers;

        $supportedTokenTypes = [];
        foreach ($tokenTypes as $tokenType) {
            $supportedTokenTypes[] = $tokenType;
        }
        $this->tokenTypes = $supportedTokenTypes;
    }

    /**
     * This method returns all checkers handled by this manager.
     *
     * @return HeaderChecker[]
     */
    public function getCheckers(): array
    {
        return $this->checkers;
    }

    /**
     * This method checks all the header parameters passed as argument. All header parameters are checked against the
     * header parameter checkers. If one fails, the InvalidHeaderException is thrown.
     *
     * @param string[] $mandatoryHeaderParameters
     */
    public function check(JWT $jwt, int $index, array $mandatoryHeaderParameters = []): void
    {
        foreach ($this->tokenTypes as $tokenType) {
            if ($tokenType->supports($jwt)) {
                $protected = [];
                $unprotected = [];
                $tokenType->retrieveTokenHeaders($jwt, $index, $protected, $unprotected);
                HeaderParameterChecker::checkDuplicates($protected, $unprotected);
                $this->checkMandatoryHeaderParameters($mandatoryHeaderParameters, $protected, $unprotected);
                $this->checkHeaders($protected, $unprotected, $jwt instanceof JWE);

                return;
            }
        }

        throw new InvalidArgumentException('Unsupported token type.');
    }

    /**
     * @param string[] $mandatoryHeaderParameters
     */
    private function checkMandatoryHeaderParameters(
        array $mandatoryHeaderParameters,
        array $protected,
        array $unprotected
    ): void {
        if (count($mandatoryHeaderParameters) === 0) {
            return;
        }
        $diff = array_keys(
            array_diff_key(array_flip($mandatoryHeaderParameters), array_merge($protected, $unprotected))
        );
        if (count($diff) !== 0) {
            throw new MissingMandatoryHeaderParameterException(sprintf(
                'The following header parameters are mandatory: %s.',
                implode(', ', $diff)
            ), $diff);
        }
    }

    private function checkHeaders(array $protected, array $header, bool $isEncrypted): void
    {
        $checkedHeaderParameters = [];
        foreach ($this->checkers as $headerParameter => $checker) {
            if ($checker->protectedHeaderOnly()) {
                if (array_key_exists($headerParameter, $protected)) {
                    $checker->checkHeader($protected[$headerParameter]);
                    $checkedHeaderParameters[] = $headerParameter;
                } elseif (array_key_exists($headerParameter, $header)) {
                    throw new InvalidHeaderException(sprintf(
                        'The header parameter "%s" must be protected.',
                        $headerParameter
                    ), $headerParameter, $header[$headerParameter]);
                }
            } else {
                if (array_key_exists($headerParameter, $protected)) {
                    $checker->checkHeader($protected[$headerParameter]);
                    $checkedHeaderParameters[] = $headerParameter;
                } elseif (array_key_exists($headerParameter, $header)) {
                    $checker->checkHeader($header[$headerParameter]);
                    $checkedHeaderParameters[] = $headerParameter;
                }
            }
        }
        $this->checkCriticalHeader($protected, $header, $checkedHeaderParameters, $isEncrypted);
    }

    /**
     * The list names the extensions the recipient must understand: it is not empty, it has no duplicate and it does not
     * contain the header parameters of the specification (RFC 7515 section 4.1.11 and RFC 7516 section 4.1.13).
     *
     * @param string[] $checkedHeaderParameters
     */
    private function checkCriticalHeader(
        array $protected,
        array $header,
        array $checkedHeaderParameters,
        bool $isEncrypted
    ): void {
        if (array_key_exists('crit', $protected)) {
            $crit = $protected['crit'];
            if (! is_array($crit) || $crit !== array_filter($crit, is_string(...))) {
                throw new InvalidHeaderException(
                    'The header "crit" must be a list of header parameters.',
                    'crit',
                    $protected['crit']
                );
            }
            $diff = array_diff($crit, $checkedHeaderParameters);
            if (count($diff) !== 0) {
                throw new InvalidHeaderException(sprintf(
                    'One or more header parameters are marked as critical, but they are missing or have not been checked: %s.',
                    implode(', ', array_values($diff))
                ), 'crit', $protected['crit']);
            }
            if ($crit === []) {
                throw new InvalidHeaderException('The header "crit" must not be an empty list.', 'crit', $crit);
            }
            if ($crit !== array_unique($crit)) {
                throw new InvalidHeaderException(
                    'The header "crit" must not contain duplicated header parameters.',
                    'crit',
                    $crit
                );
            }
            $specified = array_intersect($crit, [
                ...self::SPECIFICATION_HEADER_PARAMETERS,
                ...($isEncrypted ? self::ENCRYPTION_HEADER_PARAMETERS : []),
            ]);
            if ($specified !== []) {
                throw new InvalidHeaderException(sprintf(
                    'The header "crit" must only list extensions, but it contains header parameters defined by the specification: %s.',
                    implode(', ', $specified)
                ), 'crit', $crit);
            }
        } elseif (array_key_exists('crit', $header)) {
            throw new InvalidHeaderException('The header parameter "crit" must be protected.', 'crit', $header['crit']);
        }
    }
}
