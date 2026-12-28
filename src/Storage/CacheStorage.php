<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security\Storage;

class CacheStorage implements StorageInterface
{
    private string $dir;
    private string $prefix;

    public function __construct(array $config)
    {
        $this->prefix = $config['prefix'] ?? 'security_';
        $basePath = ($config['path'] ?? '') ?: sys_get_temp_dir();
        $this->dir = rtrim($basePath, '/') . '/security_cache';
    }

    public function get(string $key): mixed
    {
        $path = $this->path($key);
        if (!file_exists($path)) {
            return null;
        }

        $contents = @file_get_contents($path);
        if ($contents === false) {
            return null;
        }

        $data = json_decode($contents, true);
        if (!is_array($data) || !array_key_exists(0, $data)) {
            return null;
        }

        // Check expiry: stored as [expiry, key, value]; legacy [expiry, value]
        if ($data[0] > 0 && $data[0] < time()) {
            @unlink($path);
            return null;
        }
        if (count($data) >= 3 && $data[1] !== $key) {
            return null; // md5 collision guard
        }
        return count($data) >= 3 ? $data[2] : $data[1];
    }

    public function set(string $key, mixed $value): void
    {
        $this->ensureDir();
        $path = $this->path($key);
        $encoded = json_encode([0, $key, $value], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        if ($encoded === false) {
            return;
        }

        $tmp = $path . '.' . uniqid('', true);
        if (@file_put_contents($tmp, $encoded, LOCK_EX) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $path);
        }
    }

    public function update(string $key, callable $fn): mixed
    {
        $this->ensureDir();

        // Only the lockout / blacklist counters use update(), so one lock for
        // all keys is cheap and keeps the lock-file count bounded.
        $lockPath = $this->dir . '/.update.lock';
        $lock = @fopen($lockPath, 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            if ($lock !== false) {
                fclose($lock);
            }
            $value = $fn($this->get($key));
            $this->set($key, $value);
            return $value;
        }

        try {
            $value = $fn($this->get($key));
            $this->set($key, $value);
            return $value;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function delete(string $key): void
    {
        $path = $this->path($key);
        if (file_exists($path)) {
            @unlink($path);
        }
    }

    public function has(string $key): bool
    {
        return $this->get($key) !== null;
    }

    public function all(): array
    {
        if (!is_dir($this->dir)) {
            return [];
        }

        $result = [];
        $files = glob($this->dir . '/' . $this->prefix . '*');
        if ($files === false) {
            return [];
        }

        foreach ($files as $file) {
            $contents = @file_get_contents($file);
            $data = $contents !== false ? json_decode($contents, true) : null;
            if (!is_array($data) || count($data) < 3 || !isset($data[1])) {
                continue;
            }
            if ($data[0] > 0 && $data[0] < time()) {
                @unlink($file);
                continue;
            }
            $result[$data[1]] = $data[2];
        }

        return $result;
    }

    public function clear(): void
    {
        if (!is_dir($this->dir)) {
            return;
        }

        $files = glob($this->dir . '/' . $this->prefix . '*');
        if ($files === false) {
            return;
        }

        foreach ($files as $file) {
            @unlink($file);
        }
    }

    private function path(string $key): string
    {
        return $this->dir . '/' . $this->prefix . md5($key);
    }

    private function ensureDir(): void
    {
        if (!is_dir($this->dir)) {
            @mkdir($this->dir, 0700, true);
        }
    }
}
