<?php

declare(strict_types=1);

namespace Jose\Bundle\JoseFramework\DataCollector;

use Jose\Bundle\JoseFramework\Event\JWSBuiltFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWSBuiltSuccessEvent;
use Jose\Bundle\JoseFramework\Event\JWSVerificationFailureEvent;
use Jose\Bundle\JoseFramework\Event\JWSVerificationSuccessEvent;
use Jose\Component\Signature\JWSBuilderInterface;
use Jose\Component\Signature\JWSLoaderInterface;
use Jose\Component\Signature\JWSVerifierInterface;
use Jose\Component\Signature\Serializer\JWSSerializerManagerFactory;
use Override;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\VarDumper\Cloner\Data;
use Symfony\Component\VarDumper\Cloner\VarCloner;
use Throwable;

final class JWSCollector implements Collector, EventSubscriberInterface
{
    /**
     * @var array<JWSBuilderInterface>
     */
    private array $jwsBuilders = [];

    /**
     * @var JWSVerifierInterface[]
     */
    private array $jwsVerifiers = [];

    /**
     * @var JWSLoaderInterface[]
     */
    private array $jwsLoaders = [];

    /**
     * @var array<Data>
     */
    private array $jwsVerificationSuccesses = [];

    /**
     * @var array<Data>
     */
    private array $jwsVerificationFailures = [];

    /**
     * @var array<Data>
     */
    private array $jwsBuiltSuccesses = [];

    /**
     * @var array<Data>
     */
    private array $jwsBuiltFailures = [];

    public function __construct(
        private readonly ?JWSSerializerManagerFactory $jwsSerializerManagerFactory = null
    ) {
    }

    /**
     * @param array<string, mixed> $data
     */
    #[Override]
    public function collect(array &$data, Request $request, Response $response, ?Throwable $exception = null): void
    {
        $this->collectSupportedJWSSerializations($data);
        $this->collectSupportedJWSBuilders($data);
        $this->collectSupportedJWSVerifiers($data);
        $this->collectSupportedJWSLoaders($data);
        $this->collectEvents($data);
    }

    public function addJWSBuilder(string $id, JWSBuilderInterface $jwsBuilder): void
    {
        $this->jwsBuilders[$id] = $jwsBuilder;
    }

    public function addJWSVerifier(string $id, JWSVerifierInterface $jwsVerifier): void
    {
        $this->jwsVerifiers[$id] = $jwsVerifier;
    }

    public function addJWSLoader(string $id, JWSLoaderInterface $jwsLoader): void
    {
        $this->jwsLoaders[$id] = $jwsLoader;
    }

    #[Override]
    public static function getSubscribedEvents(): array
    {
        return [
            JWSVerificationSuccessEvent::class => ['catchJwsVerificationSuccess'],
            JWSVerificationFailureEvent::class => ['catchJwsVerificationFailure'],
            JWSBuiltSuccessEvent::class => ['catchJwsBuiltSuccess'],
            JWSBuiltFailureEvent::class => ['catchJwsBuiltFailure'],
        ];
    }

    public function catchJwsVerificationSuccess(JWSVerificationSuccessEvent $event): void
    {
        $cloner = new VarCloner();
        $this->jwsVerificationSuccesses[] = $cloner->cloneVar($event);
    }

    public function catchJwsVerificationFailure(JWSVerificationFailureEvent $event): void
    {
        $cloner = new VarCloner();
        $this->jwsVerificationFailures[] = $cloner->cloneVar($event);
    }

    public function catchJwsBuiltSuccess(JWSBuiltSuccessEvent $event): void
    {
        $cloner = new VarCloner();
        $this->jwsBuiltSuccesses[] = $cloner->cloneVar($event);
    }

    public function catchJwsBuiltFailure(JWSBuiltFailureEvent $event): void
    {
        $cloner = new VarCloner();
        $this->jwsBuiltFailures[] = $cloner->cloneVar($event);
    }

    /**
     * @param array<string, array<string, mixed>> $data
     */
    private function collectSupportedJWSSerializations(array &$data): void
    {
        $data['jws']['jws_serialization'] = [];
        if ($this->jwsSerializerManagerFactory === null) {
            return;
        }
        $serializers = $this->jwsSerializerManagerFactory->all();
        foreach ($serializers as $serializer) {
            $data['jws']['jws_serialization'][$serializer->name()] = $serializer->displayName();
        }
    }

    /**
     * @param array<string, array<string, mixed>> $data
     */
    private function collectSupportedJWSBuilders(array &$data): void
    {
        $data['jws']['jws_builders'] = [];
        foreach ($this->jwsBuilders as $id => $jwsBuilder) {
            $data['jws']['jws_builders'][$id] = [
                'signature_algorithms' => $jwsBuilder->getSignatureAlgorithmManager()
                    ->list(),
            ];
        }
    }

    /**
     * @param array<string, array<string, mixed>> $data
     */
    private function collectSupportedJWSVerifiers(array &$data): void
    {
        $data['jws']['jws_verifiers'] = [];
        foreach ($this->jwsVerifiers as $id => $jwsVerifier) {
            $data['jws']['jws_verifiers'][$id] = [
                'signature_algorithms' => $jwsVerifier->getSignatureAlgorithmManager()
                    ->list(),
            ];
        }
    }

    /**
     * @param array<string, array<string, mixed>> $data
     */
    private function collectSupportedJWSLoaders(array &$data): void
    {
        $data['jws']['jws_loaders'] = [];
        foreach ($this->jwsLoaders as $id => $jwsLoader) {
            $data['jws']['jws_loaders'][$id] = [
                'serializers' => $jwsLoader->getSerializerManager()
                    ->list(),
                'signature_algorithms' => $jwsLoader->getJwsVerifier()
                    ->getSignatureAlgorithmManager()
                    ->list(),
            ];
        }
    }

    /**
     * @param array<string, array<string, mixed>> $data
     */
    private function collectEvents(array &$data): void
    {
        $data['jws']['events'] = [
            'verification_success' => $this->jwsVerificationSuccesses,
            'verification_failure' => $this->jwsVerificationFailures,
            'built_success' => $this->jwsBuiltSuccesses,
            'built_failure' => $this->jwsBuiltFailures,
        ];
    }
}
