<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

namespace Clavia\Sdk\Test\E2e;

use Fig\Http\Message\RequestMethodInterface;
use Fig\Http\Message\StatusCodeInterface;
use RuntimeException;

use function chr;
use function bindec;
use function decbin;
use function hash_hmac;
use function html_entity_decode;
use function intdiv;
use function ord;
use function pack;
use function preg_match;
use function preg_match_all;
use function preg_replace;
use function sprintf;
use function str_pad;
use function str_split;
use function str_starts_with;
use function strlen;
use function strpos;
use function strtoupper;
use function substr;
use function time;
use function unpack;
use function usleep;

use const ENT_HTML5;
use const ENT_QUOTES;
use const PREG_SET_ORDER;
use const STR_PAD_LEFT;

/**
 * Clavia's own pages, answered as a person at a browser without JavaScript does, as clavia's Behat suite does: the
 * login form, consent, an authenticator app to set up (the six-digit code computed here, RFC 6238), the second factor,
 * and the sign-out confirmation. Each form is posted as the page wrote it, its hidden fields (`csrf_token`, `state`)
 * included.
 */
final class ClaviaPages
{
    private const string BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /** The forms this knows, in the order they are answered when a page has several. */
    private const array ANSWERED = [
        '/auth/login',
        '/auth/consent',
        '/auth/mfa/enroll/confirm',
        '/auth/mfa/enroll/continue',
        '/auth/mfa',
        '/auth/mfa/enroll',
        '/oidc/logout',
    ];

    /**
     * The forms answered so far, by action, in order.
     *
     * @var list<string>
     */
    public array $answered = [];

    /** The last time step a code was given in, so that none is given twice (RFC 6238 §5.2). */
    private int $lastStep = 0;

    public function __construct(private readonly Browser $browser)
    {
    }

    /**
     * Follows the browser's last response, and answers each page of Clavia's on the way, until Clavia sends the
     * browser to \$origin: that target, which is not requested. A page this does not know, or more than twelve of
     * them, is a failure that names where it stopped.
     */
    public function until(string $origin, Someone $who): string
    {
        $toTheApplication = static fn (string $target): bool => str_starts_with($target, $origin);
        for ($step = 0; $step < 12; ++$step) {
            $page = $this->browser->follow($toTheApplication);
            $status = $page->getStatusCode();
            if (
                $status >= StatusCodeInterface::STATUS_MULTIPLE_CHOICES
                && $status < StatusCodeInterface::STATUS_BAD_REQUEST
                && $toTheApplication($this->browser->location())
            ) {
                return $this->browser->location();
            }
            $html = (string) $page->getBody();
            $forms = self::forms($html);
            $action = null;
            foreach (self::ANSWERED as $known) {
                if (isset($forms[$known])) {
                    $action = $known;
                    break;
                }
            }
            if ($action === null) {
                throw new RuntimeException(sprintf(
                    'Clavia answered what this test does not know: %d %s',
                    $status,
                    substr((string) preg_replace('/\s+/', ' ', $html), 0, 600),
                ));
            }
            $this->answered[] = $action;
            $fields = $this->answer($action, $html, $who) + $forms[$action];
            $this->browser->request(RequestMethodInterface::METHOD_POST, Stack::ISSUER . $action, [
                'form_params' => $fields,
            ]);
        }

        throw new RuntimeException('Still on Clavia\'s pages after twelve of them.');
    }

    /**
     * The six-digit code an authenticator app shows for a base32 \$secret at \$time (RFC 6238 over RFC 4226 §5.3,
     * HMAC-SHA-1 on the 30-second step), as Clavia asks for it.
     */
    public static function totp(string $secret, int $time): string
    {
        $bits = '';
        foreach (str_split(strtoupper((string) preg_replace('/[\s=]+/', '', $secret))) as $character) {
            $value = strpos(self::BASE32, $character);
            if ($value === false) {
                throw new RuntimeException('An authenticator app\'s secret is base32.');
            }
            $bits .= str_pad(decbin($value), 5, '0', STR_PAD_LEFT);
        }
        $key = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $key .= chr((int) bindec($byte));
            }
        }
        $digest = hash_hmac('sha1', pack('J', intdiv($time, 30)), $key, true);
        $offset = ord($digest[19]) & 0x0f;
        /** @var array{1: int} $word */
        $word = unpack('N', substr($digest, $offset, 4));

        return str_pad((string) (($word[1] & 0x7fffffff) % 1_000_000), 6, '0', STR_PAD_LEFT);
    }

    /**
     * What a person types into the form posted to \$action.
     *
     * @return array<string, string>
     */
    private function answer(string $action, string $html, Someone $who): array
    {
        return match ($action) {
            '/auth/login' => ['email' => $who->email, 'password' => $who->password],
            '/auth/consent' => ['decision' => 'allow'],
            '/auth/mfa/enroll/confirm' => ['code' => $this->code($who->enrol(self::secret($html)))],
            '/auth/mfa' => ['code' => $this->code($who->totpSecret())],
            default => [],
        };
    }

    /** A code for \$secret, in a time step no code was given in yet: Clavia takes each once. */
    private function code(string $secret): string
    {
        while (intdiv(time(), 30) <= $this->lastStep) {
            usleep(500_000);
        }
        $this->lastStep = intdiv(time(), 30);

        return self::totp($secret, time());
    }

    /** The authenticator app's secret, as the set-up page writes it for those who cannot scan its QR code. */
    private static function secret(string $html): string
    {
        if (preg_match('#<p class="secret">([^<]+)</p>#', $html, $match) !== 1) {
            throw new RuntimeException('The set-up page shows no secret.');
        }

        return html_entity_decode($match[1], ENT_QUOTES | ENT_HTML5);
    }

    /**
     * The page's forms that are posted, by action, each with its hidden fields.
     *
     * @return array<string, array<string, string>>
     */
    private static function forms(string $html): array
    {
        $forms = [];
        preg_match_all('#<form\b([^>]*)>(.*?)</form>#s', $html, $matches, PREG_SET_ORDER);
        foreach ($matches as $form) {
            if (
                preg_match('/\bmethod="post"/i', $form[1]) !== 1
                || preg_match('/\baction="([^"]+)"/', $form[1], $action) !== 1
            ) {
                continue;
            }
            $fields = [];
            preg_match_all('#<input\b[^>]*>#', $form[2], $inputs);
            foreach ($inputs[0] as $input) {
                if (
                    preg_match('/\btype="hidden"/', $input) === 1
                    && preg_match('/\bname="([^"]+)"/', $input, $name) === 1
                ) {
                    $value = preg_match('/\bvalue="([^"]*)"/', $input, $found) === 1 ? $found[1] : '';
                    $fields[html_entity_decode($name[1], ENT_QUOTES | ENT_HTML5)]
                        = html_entity_decode($value, ENT_QUOTES | ENT_HTML5);
                }
            }
            $forms[html_entity_decode($action[1], ENT_QUOTES | ENT_HTML5)] = $fields;
        }

        return $forms;
    }
}
