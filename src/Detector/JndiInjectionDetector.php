<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security\Detector;

class JndiInjectionDetector extends AbstractRegexDetector
{
    public function name(): string
    {
        return 'jndi_injection';
    }

    protected function patterns(): array
    {
        return [
            '/\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|corba|nis|nds|http)s?:/i'
                                                => ['severity' => 'critical', 'detail' => 'Log4Shell JNDI injection'],
            '/\$\{(?:lower|upper)\s*:\s*j/i'
                                                => ['severity' => 'critical', 'detail' => 'Log4j lower/upper obfuscation'],
            '/\$\{::-j\}/i'             => ['severity' => 'critical', 'detail' => 'Log4j empty-lookup obfuscation'],
            '/\$\{env:[^}]*\}/i'        => ['severity' => 'high',     'detail' => 'Log4j environment variable lookup'],
            '/\$\{sys:[^}]*\}/i'        => ['severity' => 'high',     'detail' => 'Log4j system property lookup'],
            '/\$\{java:[^}]*\}/i'       => ['severity' => 'high',     'detail' => 'Log4j JVM property lookup'],
            '/\$\{(?:date|ctx|main|marker|log4j|spring|sd):/i'
                                                => ['severity' => 'medium',   'detail' => 'Log4j lookup pattern'],
            '/\$\{[^}]*:\/\/[^}]*\}/'  => ['severity' => 'critical', 'detail' => 'JNDI remote resource lookup'],
            // Any ${jndi: prefix catches lookup-obfuscated schemes like
            // ${jndi:${lower:l}${lower:d}ap://...} whose expanded text never
            // matches the scheme-specific pattern above.
            '/\$\{jndi:/i'             => ['severity' => 'critical', 'detail' => 'Log4Shell JNDI lookup'],
            // Nested lookups inside a lookup: ${j${lower:n}di:ldap://...}
            '/\$\{[^{}]*(?:\$\{[^{}]*\}[^{}]*)+:/i'
                                        => ['severity' => 'critical', 'detail' => 'Log4j nested lookup obfuscation'],
        ];
    }
}
