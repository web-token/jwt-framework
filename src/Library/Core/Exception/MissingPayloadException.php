<?php

declare(strict_types=1);

namespace Jose\Component\Core\Exception;

/**
 * Thrown by the JWS and the JWE builders when they are asked to build a token without a payload.
 *
 * It extends LogicException, the SPL class thrown by the JWE builder before version 4.3.0. The JWS builder threw a
 * RuntimeException: a catch block written for it must catch this class, or LogicException, instead.
 */
final class MissingPayloadException extends LogicException
{
}
