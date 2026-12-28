<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security\Detector;

use Erikwang2013\Security\DetectorInterface;
use Erikwang2013\Security\SecurityGuard;
use Erikwang2013\Security\ThreatResult;

class CsrfOriginDetector implements DetectorInterface
{
    public function name(): string
    {
        return 'csrf_origin';
    }

    public function priority(): int
    {
        return -15;
    }

    public function detect(array $data): array
    {
        $origin = $data['_server.HTTP_ORIGIN'] ?? '';
        if ($origin === '') {
            return [];
        }

        $host = $data['_server.HTTP_HOST'] ?? '';
        if ($host === '') {
            return [];
        }

        $originHost = parse_url($origin, PHP_URL_HOST);
        $originScheme = parse_url($origin, PHP_URL_SCHEME);
        $originPort = parse_url($origin, PHP_URL_PORT);

        // HTTP_HOST includes the port for non-default ports; parse both so the
        // hostnames and the ports can be compared separately.
        $hostParts = parse_url('http://' . $host);
        $hostName = is_array($hostParts) ? ($hostParts['host'] ?? null) : null;
        $hostPort = is_array($hostParts) ? ($hostParts['port'] ?? null) : null;
        if (!is_string($hostName) || $hostName === '') {
            $hostName = $host;
        }

        // An unparsable origin ("null" from a sandboxed iframe, a malformed
        // URL) cannot match Host. Treating it as safe is a CSRF bypass.
        if (is_string($originHost) && $originHost !== '') {
            $allowed = SecurityGuard::detectorOption('csrf_origin', 'allowed_origins', null);
            if (is_array($allowed)) {
                foreach ($allowed as $allowedOrigin) {
                    if (strtolower($originHost) === strtolower((string) $allowedOrigin)) {
                        return [];
                    }
                }
            }

            if (strtolower($originHost) === strtolower($hostName)) {
                // Same hostname still has to be the same port: an omitted port
                // means the scheme's default, so :3000 vs :8000 is cross-origin.
                $defaultPort = ['http' => 80, 'https' => 443][strtolower((string) $originScheme)] ?? null;
                $originEffective = $originPort ?? $defaultPort;
                $hostEffective = $hostPort ?? $defaultPort;
                if ($originEffective === $hostEffective) {
                    return [];
                }
            }
        }

        return [new ThreatResult(
            type: 'csrf_origin',
            severity: 'high',
            field: '_server.HTTP_ORIGIN',
            payload: $origin,
            detail: "CSRF: Origin {$origin} does not match Host {$host}",
            httpStatus: 403,
        )];
    }
}
