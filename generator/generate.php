<?php

/**
 * This file is part of clavia-auth/clavia-php, the Clavia SDK for PHP applications and APIs.
 *
 * @license   BSD-3-Clause — see the LICENSE file distributed with this source code.
 * @copyright Copyright (c) 2026 Phayne Limited. (https://phayne.io)
 */

declare(strict_types=1);

/*
 * The Management API client, generated from the document of the Clavia release composer.json states
 * (extra.clavia.release):
 *
 *   composer contract              regenerate src/Management from contract/management-api.yaml
 *   composer contract -- --fetch   download the document of that release first
 *   composer contract -- --check   change nothing; fail when the generated files and the document part
 */

use Clavia\Sdk\Generator\Contract;
use Clavia\Sdk\Generator\Refused;

require dirname(__DIR__) . '/vendor/autoload.php';

/** @var list<string> $arguments */
$arguments = array_slice($argv, 1);
try {
    $contract = Contract::inRepository(dirname(__DIR__));
    if (in_array('--fetch', $arguments, true)) {
        $contract->fetch();
        fwrite(STDOUT, sprintf("Fetched the Management API document of Clavia %s.\n", $contract->release));
    }
    if (in_array('--check', $arguments, true)) {
        $drift = $contract->drift();
        if ($drift !== []) {
            fwrite(STDERR, sprintf(
                "The client and the document of Clavia %s part: %s. Run 'composer contract' and commit.\n",
                $contract->release,
                implode(', ', $drift),
            ));
            exit(1);
        }
        fwrite(STDOUT, sprintf("The client is the document of Clavia %s's.\n", $contract->release));
        exit(0);
    }
    $written = $contract->write();
    fwrite(STDOUT, sprintf("Generated %d files from Clavia %s's document.\n", count($written), $contract->release));
} catch (Refused $refused) {
    fwrite(STDERR, $refused->getMessage() . "\n");
    exit(1);
}
