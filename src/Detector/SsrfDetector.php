<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security\Detector;

use Erikwang2013\Security\ThreatResult;

class SsrfDetector extends AbstractRegexDetector
{
    public function name(): string
    {
        return 'ssrf';
    }

    /**
     * Bracketed IPv6 literals have many equivalent spellings (expanded,
     * zero-padded, IPv4-mapped); normalise them with inet_pton instead of
     * enumerating spellings in the regex table.
     */
    public function detect(array $data): array
    {
        $threats = parent::detect($data);
        if ($threats !== []) {
            return $threats;
        }

        foreach ($data as $field => $value) {
            if (!is_string($value) || !str_contains($value, '[')) {
                continue;
            }
            if (preg_match_all('/\[([0-9a-f:.]+)\]/i', $value, $matches) < 1) {
                continue;
            }
            foreach ($matches[1] as $host) {
                $packed = @inet_pton($host);
                if ($packed === false || strlen($packed) !== 16) {
                    continue;
                }
                $detail = null;
                if ($packed === "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01") {
                    $detail = 'IPv6 loopback SSRF';
                } elseif ($packed === str_repeat("\0", 16)) {
                    $detail = 'IPv6 unspecified address SSRF';
                } elseif ((str_starts_with($packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff")
                    || str_starts_with($packed, str_repeat("\0", 12))) && ord($packed[12]) === 127) {
                    $detail = 'IPv4-mapped IPv6 loopback SSRF';
                } elseif ((ord($packed[0]) & 0xFE) === 0xFC) {
                    $detail = 'Private IPv6 network SSRF';
                } elseif (ord($packed[0]) === 0xFE && (ord($packed[1]) & 0xC0) === 0x80) {
                    $detail = 'IPv6 link-local SSRF';
                }
                if ($detail !== null) {
                    return [new ThreatResult(
                        type: 'ssrf',
                        severity: 'high',
                        field: (string) $field,
                        payload: '[' . $host . ']',
                        detail: $detail,
                    )];
                }
            }
        }

        return [];
    }

    protected function patterns(): array
    {
        return [
            '/https?:\/\/127(?:\.\d{1,3}){1,3}/i'
                                        => ['severity' => 'critical', 'detail' => 'Loopback address SSRF'],
            '/https?:\/\/localhost\b/i' => ['severity' => 'critical', 'detail' => 'Localhost SSRF'],
            '/https?:\/\/10\.\d+\.\d+\.\d+/i'
                                        => ['severity' => 'critical', 'detail' => 'Private network SSRF (10.x)'],
            '/https?:\/\/172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+/i'
                                        => ['severity' => 'critical', 'detail' => 'Private network SSRF (172.16-31.x)'],
            '/https?:\/\/192\.168\.\d+\.\d+/i'
                                        => ['severity' => 'critical', 'detail' => 'Private network SSRF (192.168.x)'],
            '/https?:\/\/169\.254\.169\.254/i'
                                        => ['severity' => 'critical', 'detail' => 'Cloud metadata endpoint SSRF'],
            '/https?:\/\/0\b/i'         => ['severity' => 'high',     'detail' => 'Zero host (0.x/loopback) SSRF'],
            '/https?:\/\/\[::1\]/i'     => ['severity' => 'high',     'detail' => 'IPv6 loopback SSRF'],
            '/\/\/\[::ffff:127\.\d+\.\d+\.\d+\]/i'
                                        => ['severity' => 'high',     'detail' => 'IPv4-mapped IPv6 loopback SSRF'],
            '/(?:gopher|dict|file):\/\//i'
                                        => ['severity' => 'high',     'detail' => 'Dangerous URI scheme for SSRF'],
            '/https?:\/\/2130706433\b/i'
                                        => ['severity' => 'critical', 'detail' => 'Decimal integer loopback SSRF'],
            '/https?:\/\/0x7f000001\b/i'
                                        => ['severity' => 'critical', 'detail' => 'Hex integer loopback SSRF'],
            '/https?:\/\/0[0-7]{1,3}\./i'
                                        => ['severity' => 'critical', 'detail' => 'Octal dotted loopback SSRF'],
            '/https?:\/\/0x7f(?:\.\d{1,3}){0,3}\b/i'
                                        => ['severity' => 'critical', 'detail' => 'Hex dotted loopback SSRF'],
            '/\[::ffff:7f00:1\]/i'      => ['severity' => 'high',     'detail' => 'IPv6 hex-mapped loopback SSRF'],
            '/\/\/(?:localhost\b|127(?:\.\d{1,3}){1,3}\b|10\.\d+\.\d+\.\d+\b|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+\b|192\.168\.\d+\.\d+\b|169\.254\.169\.254\b)/i'
                                        => ['severity' => 'critical', 'detail' => 'Protocol-relative internal host SSRF'],
        ];
    }
}
