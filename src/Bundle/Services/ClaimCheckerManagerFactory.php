<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\Services;

use Jose\Component\Checker\ClaimChecker;
use Jose\Component\Checker\ClaimCheckerManager;
use Jose\Component\Checker\ClaimCheckerManagerInterface;
use Jose\Component\Core\Util\AliasedRegistry;
use Psr\EventDispatcher\EventDispatcherInterface;

final class ClaimCheckerManagerFactory
{
    /**
     * @use AliasedRegistry<ClaimChecker>
     */
    use AliasedRegistry;

    public function __construct(
        private readonly EventDispatcherInterface $eventDispatcher
    ) {
    }

    /**
     * Creates a claim checker manager populated with the claim checkers registered under the given aliases. If an alias
     * is not supported, an InvalidArgumentException is thrown. The manager dispatches an event for each check.
     *
     * @param string[] $aliases
     */
    public function create(array $aliases): ClaimCheckerManagerInterface
    {
        return new EventDispatchingClaimCheckerManager(
            new ClaimCheckerManager($this->select($aliases, 'claim checker')),
            $this->eventDispatcher
        );
    }

    /**
     * This method adds a claim checker to this factory.
     */
    public function add(string $alias, ClaimChecker $checker): void
    {
        $this->register($alias, $checker);
    }
}
