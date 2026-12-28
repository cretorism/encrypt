<?php

namespace App\Services;

use stdClass;

/**
 * Deterministic canonical JSON encoding (RFC 8785-compatible for manifest,
 * lease, heartbeat, and trust-bundle payloads using strings, integers,
 * booleans, arrays, and nested objects).
 *
 * Preserves stdClass as JSON objects (so empty `{}` never degrades to `[]`)
 * while sorting object keys deterministically in UTF-8/ASCII byte order.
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
        if ($value instanceof stdClass) {
            $props = get_object_vars($value);
            ksort($props, SORT_STRING);
            $sorted = new stdClass;
            foreach ($props as $key => $item) {
                $sorted->{$key} = self::sortRecursive($item);
            }

            return $sorted;
        }

        if (! is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            return array_map([self::class, 'sortRecursive'], $value);
        }

        ksort($value, SORT_STRING);
        $sorted = new stdClass;
        foreach ($value as $key => $item) {
            $sorted->{(string) $key} = self::sortRecursive($item);
        }

        return $sorted;
    }
}
