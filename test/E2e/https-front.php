<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

// The https front of the example application, for its back-channel logout URI alone: what a web server terminating
// TLS is to an application in production, since PHP's built-in server speaks plain http only. The issuer posts its
// logout tokens over https (Back-Channel Logout 1.0 §2.2), from a container of Clavia's stack, to
// `app.clavia.test` (test/E2e/compose.override.yaml). Started by ExampleApp, on every interface:
//
//     CLAVIA_FRONT_PORT=… CLAVIA_FRONT_BACKEND=… CLAVIA_FRONT_CERT=… CLAVIA_FRONT_KEY=… php test/E2e/https-front.php
//
// One connection at a time, each answered and closed: a logout token is one small POST.

$setting = static function (string $name): string {
    $value = getenv($name);
    if (!is_string($value) || $value === '') {
        throw new RuntimeException($name . ' is not set.');
    }

    return $value;
};

$backend = 'tcp://127.0.0.1:' . $setting('CLAVIA_FRONT_BACKEND');
$context = stream_context_create(['ssl' => [
    'local_cert' => $setting('CLAVIA_FRONT_CERT'),
    'local_pk' => $setting('CLAVIA_FRONT_KEY'),
]]);
$server = stream_socket_server(
    'tls://0.0.0.0:' . $setting('CLAVIA_FRONT_PORT'),
    $code,
    $message,
    STREAM_SERVER_BIND | STREAM_SERVER_LISTEN,
    $context,
);
if ($server === false) {
    throw new RuntimeException('The https front cannot listen: ' . $message);
}

/**
 * The request on \$connection, its head and its body, or null when it is cut short.
 *
 * @return array{string, string}|null
 */
$read = static function (mixed $connection): ?array {
    if (!is_resource($connection)) {
        return null;
    }
    $request = '';
    while (!str_contains($request, "\r\n\r\n")) {
        $chunk = fread($connection, 8192);
        if ($chunk === false || $chunk === '') {
            return null;
        }
        $request .= $chunk;
    }
    [$head, $body] = explode("\r\n\r\n", $request, 2) + [1 => ''];
    $length = preg_match('/^Content-Length:[ \t]*(\d+)[ \t]*$/mi', $head, $match) === 1 ? (int) $match[1] : 0;
    while (strlen($body) < $length) {
        $chunk = fread($connection, 8192);
        if ($chunk === false || $chunk === '') {
            return null;
        }
        $body .= $chunk;
    }

    return [$head, $body];
};

while (true) {
    // A connection whose handshake fails (a port scan, a client that trusts nothing) is no reason to stop.
    $connection = @stream_socket_accept($server, -1);
    if ($connection === false) {
        continue;
    }
    stream_set_timeout($connection, 10);
    $request = $read($connection);
    if ($request === null) {
        fclose($connection);
        continue;
    }
    [$head, $body] = $request;
    $lines = explode("\r\n", $head);
    $requestLine = array_shift($lines);
    if (preg_match('#^POST /auth/backchannel-logout HTTP/1\.[01]$#D', $requestLine) !== 1) {
        fwrite($connection, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        fclose($connection);
        continue;
    }
    $headers = array_filter($lines, static fn (string $line): bool => preg_match('/^Connection:/i', $line) !== 1);
    $upstream = stream_socket_client($backend, $code, $message, 5);
    if ($upstream === false) {
        fwrite($connection, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        fclose($connection);
        continue;
    }
    stream_set_timeout($upstream, 10);
    fwrite($upstream, $requestLine . "\r\n" . implode("\r\n", $headers) . "\r\nConnection: close\r\n\r\n" . $body);
    fwrite($connection, (string) stream_get_contents($upstream));
    fclose($upstream);
    fclose($connection);
}
