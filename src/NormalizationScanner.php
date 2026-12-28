<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security;

/**
 * Scans decoded variants of request values that carry an encoding signal, so
 * the regex detectors are not bypassed by URL encoding, fullwidth characters
 * or HTML entities.
 *
 * Values are never rewritten in place: the original scan has already run and
 * both can fire. Each variant is run through the same chain in a separate
 * pass, so a detector picks up the bypass without any change of its own.
 *
 * Every variant is gated on a cheap pre-check — a value without '%' never
 * calls urldecode() — so a request with no encoding pays nothing extra.
 */
final class NormalizationScanner
{
    /** @var array<string, string>|null fullwidth byte-sequence => ASCII, built once */
    private static ?array $fullwidthMap = null;

    /**
     * @return ThreatResult[]
     */
    public static function scan(DetectorChain $chain, array $data, array $config): array
    {
        if (empty($config['enabled'])) {
            return [];
        }

        // Group decoded values by variant so the chain runs once per variant,
        // not once per value
        $byVariant = [];
        foreach ($data as $key => $value) {
            if (!is_string($value) || $value === '') {
                continue;
            }
            foreach (self::variants($value, $config) as $variant => $decoded) {
                $byVariant[$variant][$key] = $decoded;
            }
        }

        $threats = [];
        foreach ($byVariant as $variant => $variantData) {
            foreach ($chain->scan($variantData) as $threat) {
                $threats[] = new ThreatResult(
                    type: $threat->type,
                    severity: $threat->severity,
                    field: $threat->field,
                    payload: $threat->payload,
                    // Lets a decoded hit be told apart from the original hit
                    // in the log line
                    detail: $threat->detail . ' [decoded:' . $variant . ']',
                    httpStatus: $threat->httpStatus,
                );
            }
        }

        return $threats;
    }

    /**
     * @return array<string, string> variant name => decoded value
     */
    private static function variants(string $value, array $config): array
    {
        $out = [];
        $seen = [$value => true];

        // The fullwidth-normalized form joins the raw value as a second base,
        // so a fullwidth-encoded payload (％3Cscript％3E) is caught too and not
        // just fullwidth letters like Ｓｅｌｅｃｔ
        $bases = [['raw', $value]];
        if (!empty($config['fullwidth'])
            && preg_match('/[\x{FF01}-\x{FF5E}\x{FF60}]/u', $value) === 1) {
            $normalized = self::fullwidthToAscii($value);
            if ($normalized !== $value && $normalized !== '') {
                $out['fullwidth'] = $normalized;
                $seen[$normalized] = true;
                $bases[] = ['fullwidth', $normalized];
            }
        }

        foreach ($bases as [$baseName, $base]) {
            foreach (self::encodingVariants($base, $config) as $variant => $decoded) {
                if (!isset($out[$variant])) {
                    $out[$variant] = $decoded;
                    $seen[$decoded] = true;
                } elseif ($out[$variant] !== $decoded) {
                    // The raw base already claimed this label with a different
                    // value (e.g. `<ｓｃｒｉｐｔ>` vs `<script>`): keep both.
                    $alt = $baseName === 'fullwidth' ? 'fullwidth+' . $variant : $variant . '+' . $baseName;
                    if (!isset($out[$alt]) && !isset($seen[$decoded])) {
                        $out[$alt] = $decoded;
                        $seen[$decoded] = true;
                    }
                }
            }
        }

        // Encodings stacked on top of each other (entity+url, fullwidth+entity,
        // url+fullwidth, ...). Bounded passes over the values found above; the
        // `seen` map keeps a pathological value from multiplying variants.
        $transforms = self::transforms($config);
        $frontier = $out;
        for ($depth = 0; $depth < 3 && $frontier !== []; $depth++) {
            $nextFrontier = [];
            foreach ($frontier as $label => $current) {
                foreach ($transforms as $name => $transform) {
                    $decoded = $transform($current);
                    if ($decoded === null || isset($seen[$decoded])) {
                        continue;
                    }
                    $nextLabel = $label . '+' . $name;
                    if (isset($out[$nextLabel])) {
                        continue;
                    }
                    $out[$nextLabel] = $decoded;
                    $seen[$decoded] = true;
                    $nextFrontier[$nextLabel] = $decoded;
                }
            }
            $frontier = $nextFrontier;
        }

        return $out;
    }

    /**
     * @return array<string, callable(string): ?string>
     */
    private static function transforms(array $config): array
    {
        $transforms = [];

        if (!empty($config['fullwidth'])) {
            $transforms['fullwidth'] = static function (string $value): ?string {
                if (preg_match('/[\x{FF01}-\x{FF5E}\x{FF60}]/u', $value) !== 1) {
                    return null;
                }
                $normalized = self::fullwidthToAscii($value);
                return $normalized !== $value && $normalized !== '' ? $normalized : null;
            };
        }

        if (!empty($config['urldecode'])) {
            $transforms['urldecode'] = static function (string $value): ?string {
                if (!str_contains($value, '%')) {
                    return null;
                }
                $decoded = urldecode($value);
                return $decoded !== $value && $decoded !== '' ? $decoded : null;
            };
        }

        if (!empty($config['entities'])) {
            $transforms['entities'] = static function (string $value): ?string {
                if (!str_contains($value, '&')) {
                    return null;
                }
                $decoded = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                return $decoded !== $value && $decoded !== '' ? $decoded : null;
            };
        }

        return $transforms;
    }

    /**
     * @return array<string, string>
     */
    private static function encodingVariants(string $value, array $config): array
    {
        $out = [];

        if (!empty($config['urldecode']) && str_contains($value, '%')) {
            $decoded = urldecode($value);
            $variant = 'urldecode';
            // A second round catches double-encoded payloads (%2527)
            if ($decoded !== $value && str_contains($decoded, '%')) {
                $decoded = urldecode($decoded);
                $variant = 'urldecode2';
            }
            if ($decoded !== $value && $decoded !== '') {
                $out[$variant] = $decoded;
            }
        }

        // Any '&' may start an entity: gating on '&#'/'&amp;' alone let the
        // named forms through untouched — `&lt;script&gt;` reached no detector
        // at all, while its numeric twin `&#60;script&#62;` was caught.
        if (!empty($config['entities']) && str_contains($value, '&')) {
            $decoded = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            $variant = 'entities';
            if ($decoded !== $value && str_contains($decoded, '&')) {
                $decoded = html_entity_decode($decoded, ENT_QUOTES | ENT_HTML5, 'UTF-8');
                $variant = 'entities2';
            }
            if ($decoded !== $value && $decoded !== '') {
                $out[$variant] = $decoded;
            }
        }

        return $out;
    }

    /**
     * Fullwidth ASCII forms to halfwidth. Byte-level strtr so it needs no
     * mbstring extension.
     */
    private static function fullwidthToAscii(string $value): string
    {
        if (self::$fullwidthMap === null) {
            $map = [self::utf8(0xFF60) => ' ']; // U+FF60 fullwidth space
            for ($i = 0x21; $i <= 0x7E; $i++) {
                $map[self::utf8(0xFEE0 + $i)] = chr($i); // U+FF01-U+FF5E
            }
            self::$fullwidthMap = $map;
        }

        return strtr($value, self::$fullwidthMap);
    }

    private static function utf8(int $cp): string
    {
        return chr(0xE0 | ($cp >> 12))
            . chr(0x80 | (($cp >> 6) & 0x3F))
            . chr(0x80 | ($cp & 0x3F));
    }
}
