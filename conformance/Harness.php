<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Conformance;

use Clavia\Sdk\Application\SessionKeys;
use Clavia\Sdk\KeySet;
use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Psr7\UriResolver;
use GuzzleHttp\Psr7\Utils;
use JsonException;
use Redis;
use RuntimeException;
use Throwable;

use function array_filter;
use function array_map;
use function array_values;
use function bin2hex;
use function count;
use function dirname;
use function exec;
use function explode;
use function fclose;
use function file_get_contents;
use function file_put_contents;
use function filesize;
use function fopen;
use function fread;
use function fseek;
use function fsockopen;
use function getenv;
use function http_build_query;
use function implode;
use function in_array;
use function is_array;
use function is_dir;
use function is_file;
use function is_resource;
use function is_string;
use function json_decode;
use function json_encode;
use function ksort;
use function microtime;
use function mkdir;
use function preg_match;
use function proc_get_status;
use function proc_open;
use function proc_terminate;
use function random_bytes;
use function sleep;
use function sprintf;
use function str_contains;
use function str_starts_with;
use function strlen;
use function trim;
use function usleep;

use const CURLOPT_CONNECT_TO;
use const JSON_PRETTY_PRINT;
use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;
use const PHP_BINARY;
use const SORT_STRING;

/**
 * The OpenID Foundation relying-party plans, with the example application of `examples/app` as the relying party
 * (`conformance/README.md`), as `@clavia-auth/core`'s `conformance/harness.mjs` does for the core.
 *
 * `conformance/run.sh` starts the suite and runs this (`conformance/run.php`). The application runs under PHP's
 * built-in server as it is published, configured by its README's variables for the issuer each module is:
 * `https://suite.clavia.test/test/a/clavia-php/`. The suite's TLS front terminates TLS for it as
 * `https://rp.clavia.test:{port}`, as a web server does in production. For each module of each plan, the suite
 * becomes that issuer and waits; the harness then goes through what the module expects as a browser does, with a new
 * cookie jar: the sign-in (the suite's authorization endpoint answers at once, with no page), the callback, and for
 * the logout plan the application's sign-out, after which the suite posts a logout token to the application's
 * back-channel URI. A module that hands the relying party something it must refuse passes when the relying party
 * stops there.
 *
 * Each module's outcome is compared with the baseline, in both directions ({@see Comparison}): any difference
 * exits 1.
 */
final class Harness
{
    public const string ALIAS = 'clavia-php';
    public const string CLIENT_ID = 'clavia-php-rp';

    private const string SUITE = 'https://suite.clavia.test';

    /** Where examples/app/RedisCache.php keeps the SDK's cache (its default prefix). */
    private const string CACHE_PREFIX = 'clavia-example:cache:';

    /** The plans the SDK is certified against, with the variants each needs, and whether the module signs out. */
    private const array STATIC = ['client_registration' => 'static_client', 'request_type' => 'plain_http_request'];
    private const array CONFIGURED = self::STATIC + [
        'client_auth_type' => 'client_secret_basic',
        'response_mode' => 'default',
    ];
    private const array PLANS = [
        ['oidcc-client-basic-certification-test-plan', self::STATIC, false],
        ['oidcc-client-config-certification-test-plan', self::CONFIGURED, false],
        ['oidcc-client-back-channel-logout-rp-basic', self::CONFIGURED, true],
    ];

    /** The application's log lines (examples/app's logger writes `[level] message {context}`), not the server's. */
    private const string LOGGED = '/^\[(debug|info|notice|warning|error|critical|alert|emergency)\] /';

    private readonly string $rp;
    private readonly string $clientSecret;
    private readonly Client $suite;

    /** @var resource|null */
    private $application = null;
    private readonly string $applicationLog;
    private int $applicationLogRead = 0;

    /** @var list<string> */
    private array $lines = [];

    /**
     * @param string $out the report's directory
     * @param string $certificate the run's certificate, the only one trusted
     */
    public function __construct(
        private readonly string $out,
        private readonly string $certificate,
        private readonly int $suitePort,
        private readonly int $rpPort,
        private readonly int $applicationPort,
        private readonly string $applicationBind,
        private readonly int $redisPort,
    ) {
        $this->rp = sprintf('https://rp.clavia.test:%d', $rpPort);
        $this->clientSecret = bin2hex(random_bytes(24));
        $this->applicationLog = $out . '/application.log';
        $this->suite = $this->client();
    }

    /** The harness's settings, from the environment conformance/run.sh sets. */
    public static function fromEnvironment(string $out): self
    {
        $setting = static function (string $name, string $default): string {
            $value = getenv($name);

            return is_string($value) && $value !== '' ? $value : $default;
        };

        return new self(
            $out,
            $setting('CLAVIA_CONFORMANCE_CA', dirname(__DIR__) . '/conformance/.work/certs/clavia.test.pem'),
            (int) $setting('CLAVIA_CONFORMANCE_PORT', '19443'),
            (int) $setting('CLAVIA_CONFORMANCE_RP_PORT', '19444'),
            (int) $setting('CLAVIA_CONFORMANCE_APP_PORT', '19480'),
            // 127.0.0.1 is enough with Docker Desktop; on Linux the suite's front reaches this machine on the Docker
            // bridge, so CI binds every address of its throwaway runner.
            $setting('CLAVIA_CONFORMANCE_RP_BIND', '127.0.0.1'),
            (int) $setting('CLAVIA_CONFORMANCE_REDIS_PORT', '19379'),
        );
    }

    /**
     * Every module of every plan (those whose name contains \$only, when given), compared with the baseline at
     * \$baselinePath, or recorded there with \$writeBaseline.
     *
     * @return int 0 when every module has its baseline outcome, 1 otherwise
     */
    public function run(string $baselinePath, bool $writeBaseline, ?string $only): int
    {
        if (!is_dir($this->out)) {
            mkdir($this->out, 0o777, true);
        }
        $this->startApplication();
        try {
            [$results, $failures] = $this->plans($only);
        } finally {
            $this->stopApplication();
        }

        ksort($results, SORT_STRING);
        $this->write('results.json', self::json($results));
        $this->write('failures.json', self::json($failures === [] ? (object) [] : $failures));
        $this->write('run.log', implode("\n", $this->lines) . "\n");
        if ($only !== null) {
            echo sprintf("Only the plans matching \"%s\" ran: the baseline is not compared.\n", $only);

            return 0;
        }

        /** @var array<string, mixed> $baseline */
        $baseline = [];
        if (is_file($baselinePath)) {
            /** @var mixed $read */
            $read = json_decode((string) file_get_contents($baselinePath), true, 512, JSON_THROW_ON_ERROR);
            /** @var array<string, mixed> $baseline */
            $baseline = is_array($read) ? $read : [];
        }
        if ($writeBaseline) {
            // A failure pinned to its reason stays pinned while the module still fails for it.
            file_put_contents($baselinePath, self::json(Comparison::nextBaseline($baseline, $results, $failures)));
            echo sprintf("Recorded as %s.\n", $baselinePath);

            return 0;
        }

        $differences = Comparison::differences($baseline, $results, $failures);
        $count = count($results);
        $report = $differences === []
            ? sprintf("Every one of the %d modules has its baseline outcome.\n", $count)
            : implode("\n", [
                sprintf('%d of %d modules differ from `conformance/baseline.json`:', count($differences), $count),
                '',
                '| Module | Baseline | This run | |',
                '|---|---|---|---|',
                ...array_map(
                    static fn (array $row): string => sprintf(
                        '| `%s` | %s | %s | %s |',
                        $row['name'],
                        $row['expected'],
                        $row['actual'],
                        $row['why'],
                    ),
                    $differences,
                ),
                '',
                'A regression is a bug or a change to explain. A module that now does better means the baseline is',
                'stale: update it (`--write-baseline`, or by hand) in the change that improved it. An accepted failure',
                'that now fails for another reason is a new failure, hidden behind the accepted one until now.',
                '',
            ]);
        $this->write('report.md', $report);
        echo $report;

        return $differences === [] ? 0 : 1;
    }

    /**
     * Each plan's modules run, their outcomes, and the failures the suite logged for those that failed.
     *
     * @return array{array<string, string>, array<string, list<string>>}
     */
    private function plans(?string $only): array
    {
        $results = [];
        $failures = [];
        foreach (self::PLANS as [$plan, $variant, $logout]) {
            if ($only !== null && !str_contains($plan, $only)) {
                continue;
            }
            $created = $this->api(RequestMethodInterface::METHOD_POST, 'api/plan?' . http_build_query([
                'planName' => $plan,
                'variant' => self::json($variant, false),
            ]), $this->configuration());
            $id = self::text($created, 'id');
            $planName = $plan . self::variantName($variant);
            $this->log(sprintf('Plan %s: %s', $planName, $id));

            /** @var mixed $modules */
            $modules = $created['modules'] ?? [];
            /** @var mixed $module */
            foreach (is_array($modules) ? $modules : [] as $module) {
                if (!is_array($module)) {
                    continue;
                }
                /** @var array<string, mixed> $module */
                $test = self::text($module, 'testModule');
                /** @var mixed $moduleVariant */
                $moduleVariant = $module['variant'] ?? null;
                $moduleVariant = is_array($moduleVariant) ? $moduleVariant : null;
                $name = $planName . ' / ' . $test . self::variantName($moduleVariant);
                $this->log($test . self::variantName($moduleVariant));
                [$results[$name], $failed] = $this->module($id, $test, $moduleVariant, $logout);
                if ($failed !== []) {
                    $failures[$name] = $failed;
                }
            }

            try {
                $exported = $this->suite->request(RequestMethodInterface::METHOD_GET, self::SUITE
                    . '/api/plan/exporthtml/' . $id, ['headers' => ['Accept' => 'application/zip']]);
                $this->write($plan . '-' . $id . '.zip', (string) $exported->getBody());
            } catch (GuzzleException $error) {
                $this->log('The plan\'s export failed: ' . $error->getMessage());
            }
        }

        return [$results, $failures];
    }

    /**
     * One module: started, driven once the suite waits for the relying party, its outcome read.
     *
     * @param array<array-key, mixed>|null $variant
     * @return array{string, list<string>}
     */
    private function module(string $plan, string $test, ?array $variant, bool $logout): array
    {
        $runner = $this->api(RequestMethodInterface::METHOD_POST, 'api/runner?' . http_build_query([
            'test' => $test,
            'plan' => $plan,
        ] + ($variant === null ? [] : ['variant' => self::json($variant, false)])));
        $id = self::text($runner, 'id');
        $this->forgetTheIssuer();
        $info = $this->waitFor($id, ['WAITING', 'FINISHED'], 60);
        if (($info['status'] ?? null) === 'WAITING') {
            $finished = fn (): bool => ($this->api(RequestMethodInterface::METHOD_GET, 'api/info/' . $id)['status']
                ?? null) === 'FINISHED';
            try {
                $this->drive($test, $logout, $finished);
            } catch (Throwable $error) {
                $this->log('  the harness failed: ' . $error::class . ': ' . $error->getMessage());
            }
            $this->applicationLogged();
            $info = $this->waitFor($id, ['FINISHED'], 60);
            if (($info['status'] ?? null) === 'WAITING') {
                // Still waiting for a call the relying party never makes: its outcome is that, and the module is
                // stopped rather than left to the next one's alias conflict.
                $this->log('  the module still waits for the relying party: stopped');
                $this->suite->request(RequestMethodInterface::METHOD_DELETE, self::SUITE . '/api/runner/' . $id);
            }
        }
        /** @var mixed $result */
        $result = $info['result'] ?? $info['status'] ?? null;
        $result = is_string($result) ? $result : 'UNKNOWN';
        $this->log('  → ' . $result);
        $failures = $result === 'FAILED' ? $this->failuresOf($id) : [];
        foreach ($failures as $failure) {
            $this->log('    ' . $failure);
        }

        return [$result, $failures];
    }

    /**
     * What the module expects of a relying party: a sign-in; for a key rotation, a second sign-in once the issuer
     * has rotated its key; for the logout plan, the application's sign-out, after which the suite posts its logout
     * token.
     *
     * The application keeps the issuer's keys between requests (examples/app gives the SDK a PSR-16 cache in Redis,
     * so a back-channel logout is checked without calling the issuer), so the second sign-in of a key rotation waits
     * out the minute between key fetches ({@see KeySet::REFETCH_SECONDS}), as `@clavia-auth/core`'s harness does.
     *
     * @param callable(): bool $finished
     */
    private function drive(string $test, bool $logout, callable $finished): void
    {
        $browser = $this->client(new CookieJar());
        if (!$this->signIn($browser, $finished)) {
            return;
        }
        if (str_contains($test, 'signing-key-rotation') && !$finished()) {
            sleep(KeySet::REFETCH_SECONDS + 1);
            $this->log('  signing in again after the issuer\'s key rotation');
            $this->signIn($browser, $finished);
        }

        if ($logout) {
            $signedOut = $browser->request(RequestMethodInterface::METHOD_POST, $this->rp . '/auth/sign-out', [
                // A browser sends its origin with a form's POST; the application compares it with its own.
                'headers' => ['Origin' => $this->rp],
            ]);
            $endSession = $signedOut->getHeaderLine('Location');
            $this->log(sprintf(
                '  signed out (%d), sent to %s',
                $signedOut->getStatusCode(),
                $endSession === '' ? 'nowhere' : (string) Utils::uriFor($endSession)->withQuery(''),
            ));
            if ($endSession !== '' && !str_starts_with($endSession, $this->rp)) {
                $back = $this->toRelyingParty($browser, $endSession);
                $this->log('  the suite sent the browser back to ' . ($back ?? 'nowhere'));
            }
        }
    }

    /**
     * One sign-in, as a browser goes through it: whether the application signed the person in.
     *
     * @param callable(): bool $finished
     */
    private function signIn(Client $browser, callable $finished): bool
    {
        $started = $browser->request(RequestMethodInterface::METHOD_GET, $this->rp . '/auth/sign-in?return_to=/');
        $location = $started->getHeaderLine('Location');
        if ($started->getStatusCode() !== StatusCodeInterface::STATUS_SEE_OTHER || $location === '') {
            $this->log(sprintf('  the relying party did not start the sign-in: %d', $started->getStatusCode()));

            return false;
        }
        // A discovery module ends once the relying party has read the issuer's configuration: going on to the
        // authorization endpoint after that would be a call the module counts against it.
        if ($finished()) {
            $this->log('  the module ended once the relying party read discovery');

            return false;
        }
        $callback = $this->toRelyingParty($browser, $location);
        if ($callback === null || !str_starts_with($callback, $this->rp . '/auth/callback')) {
            $this->log('  the suite did not send the browser back: ' . ($callback ?? 'nowhere'));

            return false;
        }
        $done = $browser->request(RequestMethodInterface::METHOD_GET, (string) $callback);
        if ($done->getStatusCode() !== StatusCodeInterface::STATUS_SEE_OTHER) {
            $this->log(sprintf('  the relying party refused the sign-in (%d)', $done->getStatusCode()));

            return false;
        }
        $home = (string) $browser->request(RequestMethodInterface::METHOD_GET, $this->rp . '/')->getBody();
        if (preg_match('#<p id="person">Signed in as .*? \(([^)]*)\)\.</p>#', $home, $match) !== 1) {
            $this->log('  the relying party shows nobody signed in');

            return false;
        }
        $this->log('  signed in as ' . $match[1]);

        return true;
    }

    /** Follows the suite's redirects until the browser would come back to the relying party: where, or null. */
    private function toRelyingParty(Client $browser, string $location): ?string
    {
        $next = $location;
        for ($hop = 0; $hop < 5 && !str_starts_with($next, $this->rp); ++$hop) {
            $response = $browser->request(RequestMethodInterface::METHOD_GET, $next);
            $to = $response->getHeaderLine('Location');
            if ($to === '') {
                return null;
            }
            $next = (string) UriResolver::resolve(Utils::uriFor($next), Utils::uriFor($to));
        }

        return str_starts_with($next, $this->rp) ? $next : null;
    }

    /** What the suite is given for the plan: the client the application is, and where it is. */
    private function configuration(): array
    {
        return [
            'alias' => self::ALIAS,
            'description' => 'clavia-auth/clavia-php, Clavia\\Sdk\\Application as examples/app (conformance/)',
            // How long a module waits for a call the relying party must not make, before deciding it refused:
            // enough for a relying party that stops at once.
            'waitTimeoutSeconds' => 5,
            'client' => [
                'client_id' => self::CLIENT_ID,
                'client_secret' => $this->clientSecret,
                'redirect_uri' => $this->rp . '/auth/callback',
                'post_logout_redirect_uri' => $this->rp . '/',
                'backchannel_logout_uri' => $this->rp . '/auth/backchannel-logout',
            ],
        ];
    }

    /**
     * What the suite logged as a failure for a module: the messages a pinned failure's reason is checked against.
     *
     * @return list<string>
     */
    private function failuresOf(string $id): array
    {
        try {
            $response = $this->suite->request(RequestMethodInterface::METHOD_GET, self::SUITE . '/api/log/' . $id, [
                'headers' => ['Accept' => 'application/json'],
            ]);
            /** @var mixed $entries */
            $entries = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        } catch (GuzzleException | JsonException $error) {
            $this->log('  the module\'s log could not be read: ' . $error->getMessage());

            return [];
        }
        $failures = [];
        foreach (is_array($entries) ? $entries : [] as $entry) {
            if (!is_array($entry) || ($entry['result'] ?? null) !== 'FAILURE') {
                continue;
            }
            /** @var mixed $message */
            $message = $entry['msg'] ?? $entry['error'] ?? null;
            $failures[] = is_string($message) ? $message : 'a failure with no message';
        }

        return $failures;
    }

    /**
     * The module's information once its status is one of \$states (or it is interrupted), or when \$seconds have
     * passed.
     *
     * @param list<string> $states
     * @return array<string, mixed>
     */
    private function waitFor(string $id, array $states, int $seconds): array
    {
        $until = microtime(true) + (float) $seconds;
        while (true) {
            $info = $this->api(RequestMethodInterface::METHOD_GET, 'api/info/' . $id);
            if (in_array($info['status'] ?? null, [...$states, 'INTERRUPTED'], true) || microtime(true) > $until) {
                return $info;
            }
            usleep(500_000);
        }
    }

    /**
     * A call to the suite's API, its JSON answer.
     *
     * @return array<string, mixed>
     */
    private function api(string $method, string $path, ?array $body = null): array
    {
        $response = $this->suite->request($method, self::SUITE . '/' . $path, [
            'headers' => ['Accept' => 'application/json'] + ($body === null ? [] : [
                'Content-Type' => 'application/json',
            ]),
            'body' => $body === null ? null : self::json($body, false),
        ]);
        if ($response->getStatusCode() >= StatusCodeInterface::STATUS_BAD_REQUEST) {
            throw new RuntimeException(sprintf(
                '%s %s: %d %s',
                $method,
                $path,
                $response->getStatusCode(),
                (string) $response->getBody(),
            ));
        }
        /** @var mixed $decoded */
        $decoded = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new RuntimeException(sprintf('%s %s: not a JSON object.', $method, $path));
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * An https client reaching the suite's name and the relying party's on 127.0.0.1, trusting this run's certificate
     * alone, following no redirect; a browser when given a cookie jar.
     */
    private function client(?CookieJar $cookies = null): Client
    {
        return new Client([
            'allow_redirects' => false,
            'http_errors' => false,
            'cookies' => $cookies ?? false,
            'verify' => $this->certificate,
            // A logout's end-session call waits for the suite, which waits for its logout token to be answered.
            'timeout' => 90,
            'curl' => [CURLOPT_CONNECT_TO => [
                sprintf('suite.clavia.test:443:127.0.0.1:%d', $this->suitePort),
                sprintf('rp.clavia.test:%d:127.0.0.1:%d', $this->rpPort, $this->rpPort),
            ]],
        ]);
    }

    /**
     * The example application, under PHP's built-in server, with the settings its README lists: the issuer every
     * module is, the client the suite was given, https behind the suite's front (production, as deployed).
     */
    private function startApplication(): void
    {
        $root = dirname(__DIR__);
        // Another process there would answer for this run's application: one left by an earlier run, say.
        $socket = @fsockopen('127.0.0.1', $this->applicationPort, $code, $message, 0.1);
        if (is_resource($socket)) {
            fclose($socket);
            throw new RuntimeException(sprintf('Something already listens on %d.', $this->applicationPort));
        }
        file_put_contents($this->applicationLog, '');
        $process = proc_open(
            [
                PHP_BINARY,
                '-S',
                sprintf('%s:%d', $this->applicationBind, $this->applicationPort),
                'examples/app/index.php',
            ],
            [0 => ['file', '/dev/null', 'r'], 1 => ['file', $this->applicationLog, 'a'], 2 => [
                'file',
                $this->applicationLog,
                'a',
            ]],
            $pipes,
            $root,
            [
                'CLAVIA_ISSUER' => self::SUITE . '/test/a/' . self::ALIAS . '/',
                'CLAVIA_CLIENT_ID' => self::CLIENT_ID,
                'CLAVIA_CLIENT_SECRET' => $this->clientSecret,
                'CLAVIA_APP_URL' => $this->rp,
                'CLAVIA_SESSION_KEY' => SessionKeys::generate(),
                'CLAVIA_EXAMPLE_REDIS' => sprintf('127.0.0.1:%d', $this->redisPort),
                'CLAVIA_EXAMPLE_CONNECT_TO' => sprintf('127.0.0.1:%d', $this->suitePort),
                'CLAVIA_EXAMPLE_CA' => $this->certificate,
                // Several processes, as the application is deployed: one alone is held up by the front's connections.
                'PHP_CLI_SERVER_WORKERS' => '4',
                'PATH' => (string) getenv('PATH'),
            ],
        );
        if (!is_resource($process)) {
            throw new RuntimeException('The example application could not be started.');
        }
        $this->application = $process;
        for ($attempt = 0; $attempt < 100; ++$attempt) {
            $socket = @fsockopen('127.0.0.1', $this->applicationPort, $code, $message, 0.1);
            if (is_resource($socket)) {
                fclose($socket);

                return;
            }
            if (!proc_get_status($process)['running']) {
                throw new RuntimeException('The example application stopped: '
                    . (string) file_get_contents($this->applicationLog));
            }
            usleep(50_000);
        }
        throw new RuntimeException(sprintf('The example application is not listening on %d.', $this->applicationPort));
    }

    /**
     * Each module is an issuer of its own at the same URL, with keys of its own: what the application holds of the
     * last one (its document and keys, in the SDK's cache in Redis) is forgotten, as a relying party started afresh
     * would hold nothing. Sessions, attempts and logout tokens seen are left: they are the module's to judge.
     */
    private function forgetTheIssuer(): void
    {
        $redis = new Redis();
        $redis->connect('127.0.0.1', $this->redisPort, 2.0);
        $iterator = null;
        do {
            /** @var list<string>|false $keys */
            $keys = $redis->scan($iterator, self::CACHE_PREFIX . '*', 100);
            if (is_array($keys) && $keys !== []) {
                $redis->del($keys);
            }
        } while ($iterator > 0);
        $redis->close();
    }

    private function stopApplication(): void
    {
        if ($this->application !== null) {
            // The built-in server's workers are its children, and outlive it unless they are stopped first.
            $pid = proc_get_status($this->application)['pid'];
            exec(sprintf('pkill -TERM -P %d', $pid));
            proc_terminate($this->application);
            $this->application = null;
        }
    }

    /** What the application logged since the last module, into the run's log: its refusals, by reason and code. */
    private function applicationLogged(): void
    {
        $size = (int) filesize($this->applicationLog);
        if ($size <= $this->applicationLogRead) {
            return;
        }
        $handle = fopen($this->applicationLog, 'rb');
        if ($handle === false) {
            return;
        }
        fseek($handle, $this->applicationLogRead);
        $read = (string) fread($handle, $size - $this->applicationLogRead);
        fclose($handle);
        $this->applicationLogRead += strlen($read);
        $logged = array_values(array_filter(
            array_map(trim(...), explode("\n", $read)),
            static fn (string $line): bool => preg_match(self::LOGGED, $line) === 1,
        ));
        foreach ($logged as $line) {
            $this->log('  the application logged: ' . $line);
        }
    }

    private function log(string $line): void
    {
        $this->lines[] = $line;
        echo $line, "\n";
    }

    private function write(string $file, string $contents): void
    {
        file_put_contents($this->out . '/' . $file, $contents);
    }

    /** `[key=value]…`, sorted by key, as the suite names a variant. */
    private static function variantName(?array $variant): string
    {
        if ($variant === null) {
            return '';
        }
        ksort($variant, SORT_STRING);
        $name = '';
        /** @var mixed $value */
        foreach ($variant as $key => $value) {
            $name .= sprintf('[%s=%s]', (string) $key, is_string($value) ? $value : self::json($value, false));
        }

        return $name;
    }

    /** @param array<array-key, mixed> $object */
    private static function text(array $object, string $key): string
    {
        $value = $object[$key] ?? null;
        if (!is_string($value)) {
            throw new RuntimeException(sprintf('The suite answered no %s.', $key));
        }

        return $value;
    }

    private static function json(mixed $value, bool $pretty = true): string
    {
        $flags = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;

        return json_encode($value, $pretty ? $flags | JSON_PRETTY_PRINT : $flags) . ($pretty ? "\n" : '');
    }
}
