<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security\Detector;

class OpenRedirectDetector extends AbstractRegexDetector
{
    public function name(): string
    {
        return 'open_redirect';
    }

    protected function patterns(): array
    {
        return [
            '/^\s*\/\/(?:[^\s\/@]+@)*[\w-]+(?:\.[\w-]+)+/i' => ['severity' => 'high',     'detail' => 'Protocol-relative URL redirect (//domain)'],
            '/^https?:\/\/(?:[^\/]+\/)*@/i'
                                                => ['severity' => 'high',     'detail' => 'User-info redirect (URL credentials)'],
            '/^\s*javascript\s*:(?!\s*(?-i:[A-Z]))/i'
                                                => ['severity' => 'critical', 'detail' => 'JavaScript URI redirect'],
            '/^\s*data\s*:\s*text\/html/i'
                                                => ['severity' => 'critical', 'detail' => 'Data URI redirect'],
            '/^\s*vbscript\s*:/i'       => ['severity' => 'critical', 'detail' => 'VBScript URI redirect'],
            '/\\\\x[0-9a-f]{2}/i'       => ['severity' => 'medium',   'detail' => 'Hex-encoded character in redirect'],
            '/%40\w+\.\w{2,}/i'         => ['severity' => 'medium',   'detail' => 'URL-encoded user-info redirect'],
            '/https?:\/\/(?:[^\/]+)@[^\/]+\.[a-z]{2,}/i'
                                                => ['severity' => 'high',     'detail' => 'Absolute URL with embedded credentials'],
            '/^\s*\\\\\w+\.[a-z]{2,}/i' => ['severity' => 'high',     'detail' => 'Backslash-prefixed redirect (\\domain)'],
            '/^\s*%2[fF]%2[fF](?:[^\s\/@%]+@)*[\w-]+(?:\.[\w-]+)+/i'
                                                => ['severity' => 'high',     'detail' => 'Encoded protocol-relative redirect'],
            // Browsers treat backslashes as slashes in special-scheme URLs:
            // /\evil.com, \/evil.com and \\evil.com all resolve to //evil.com.
            '/^\s*(?!\/\/)[\/\\\\]{2}(?:[^\s\/@\\\\]+@)*[\w-]+(?:\.[\w-]+)+/i'
                                                => ['severity' => 'high',     'detail' => 'Mixed-slash protocol-relative URL redirect'],
            '/^\s*(?:https?|ftp):(?!\/\/)[^\s\/\\\\@]+(?:\.[\w-]+)+/i'
                                                => ['severity' => 'high',     'detail' => 'Scheme without slashes redirect'],
        ];
    }
}
