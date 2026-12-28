<?php

namespace App\Services;

/**
 * Deterministic canonical JSON encoding (RFC 8785-compatible for manifest,
 * lease, and trust-bundle payloads using strings, integers, booleans, arrays,
 * and nested objects).
 */
final class CanonicalJson
{
    public static function encode(mixed $value): string
    {
        $normalized = self::sortRecursive($value);

        return json_encode(
            $normalized,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
        );
    }

    private static function sortRecursive(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            return array_map([self::class, 'sortRecursive'], $value);
        }

        ksort($value, SORT_STRING);
        foreach ($value as $key => $item) {
            $value[$key] = self::sortRecursive($item);
        }

        return $value;
    }
}
