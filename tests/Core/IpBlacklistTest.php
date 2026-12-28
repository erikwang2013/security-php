<?php

declare(strict_types=1);

/**
 * Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
 */

namespace Erikwang2013\Security\Tests\Core;

use Erikwang2013\Security\IpBlacklist;
use Erikwang2013\Security\Storage\FileStorage;
use Erikwang2013\Security\Storage\StorageInterface;
use PHPUnit\Framework\TestCase;

class IpBlacklistTest extends TestCase
{
    private IpBlacklist $blacklist;
    private FileStorage $storage;

    protected function setUp(): void
    {
        $this->storage = new FileStorage([
            'path' => sys_get_temp_dir() . '/test_ip_blacklist.json',
        ]);
        $this->blacklist = new IpBlacklist([
            'enabled' => true,
            'max_attempts' => 5,
            'window_seconds' => 60,
            'ban_duration_seconds' => 900,
        ], $this->storage);
    }

    protected function tearDown(): void
    {
        $this->blacklist->reset();
    }

    public function testInitiallyNotBanned(): void
    {
        $this->assertFalse($this->blacklist->isBanned('192.168.1.1'));
    }

    /**
     * Parallel attacks from one IP used to overwrite each other's counter, so
     * the ban never reached max_attempts.
     */
    public function testRecordUsesAtomicUpdate(): void
    {
        $storage = new class implements StorageInterface {
            public int $gets = 0;
            private array $data = [];

            public function get(string $key): mixed
            {
                $this->gets++;
                return $this->data[$key] ?? null;
            }

            public function set(string $key, mixed $value): void
            {
                $this->data[$key] = $value;
            }

            public function update(string $key, callable $fn): mixed
            {
                $value = $fn($this->data[$key] ?? null);
                $this->data[$key] = $value;
                return $value;
            }

            public function delete(string $key): void
            {
                unset($this->data[$key]);
            }

            public function has(string $key): bool
            {
                return isset($this->data[$key]);
            }

            public function all(): array
            {
                return $this->data;
            }

            public function clear(): void
            {
                $this->data = [];
            }
        };

        $blacklist = new IpBlacklist([
            'max_attempts' => 3,
            'window_seconds' => 60,
            'ban_duration_seconds' => 900,
        ], $storage);

        $this->assertNull($blacklist->record('203.0.113.1'));
        $this->assertNull($blacklist->record('203.0.113.1'));
        $this->assertNotNull($blacklist->record('203.0.113.1'));
        $this->assertSame(0, $storage->gets, 'record() must use update(), not get()+set()');
        $this->assertTrue($blacklist->isBanned('203.0.113.1'));
    }

    public function testRecordDoesNotBanUnderThreshold(): void
    {
        for ($i = 0; $i < 4; $i++) {
            $result = $this->blacklist->record('10.0.0.1');
            $this->assertNull($result);
        }
        $this->assertFalse($this->blacklist->isBanned('10.0.0.1'));
    }

    public function testRecordBansOnThreshold(): void
    {
        for ($i = 0; $i < 4; $i++) {
            $this->blacklist->record('10.0.0.2');
        }
        // 5th attempt triggers ban
        $result = $this->blacklist->record('10.0.0.2');
        $this->assertNotNull($result);
        $this->assertGreaterThan(time(), $result['banned_until']);
        $this->assertTrue($this->blacklist->isBanned('10.0.0.2'));
    }

    public function testBanExpiresAfterDuration(): void
    {
        $storage = new FileStorage([
            'path' => sys_get_temp_dir() . '/test_ip_blacklist_expire.json',
        ]);
        $shortBan = new IpBlacklist([
            'enabled' => true,
            'max_attempts' => 2,
            'window_seconds' => 60,
            'ban_duration_seconds' => 0,
        ], $storage);

        $shortBan->record('10.0.0.3');
        $shortBan->record('10.0.0.3');

        $this->assertFalse($shortBan->isBanned('10.0.0.3'));
        $shortBan->reset();
    }

    public function testCounterResetsAfterWindowExpires(): void
    {
        $storage = new FileStorage([
            'path' => sys_get_temp_dir() . '/test_ip_blacklist_window.json',
        ]);
        $shortWindow = new IpBlacklist([
            'enabled' => true,
            'max_attempts' => 5,
            'window_seconds' => 0,
            'ban_duration_seconds' => 900,
        ], $storage);

        $shortWindow->record('10.0.0.4');
        // Window expired, counter should reset
        $result = $shortWindow->record('10.0.0.4');
        $this->assertNull($result);
        $this->assertFalse($shortWindow->isBanned('10.0.0.4'));
        $shortWindow->reset();
    }

    public function testMultipleIpsTrackedIndependently(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->blacklist->record('192.168.1.100');
        }
        $this->assertTrue($this->blacklist->isBanned('192.168.1.100'));
        $this->assertFalse($this->blacklist->isBanned('192.168.1.200'));

        $this->blacklist->record('192.168.1.200');
        $this->assertFalse($this->blacklist->isBanned('192.168.1.200'));
    }

    public function testGetBanInfoReturnsNullForUnbannedIp(): void
    {
        $this->assertNull($this->blacklist->getBanInfo('10.0.0.99'));
    }

    public function testGetBanInfoReturnsDataForBannedIp(): void
    {
        for ($i = 0; $i < 5; $i++) {
            $this->blacklist->record('172.16.0.1');
        }
        $info = $this->blacklist->getBanInfo('172.16.0.1');
        $this->assertNotNull($info);
        $this->assertSame(5, $info['count']);
        $this->assertGreaterThan(time(), $info['banned_until']);
    }

    // ──────────────── STORAGE BACKEND TESTS ────────────────

    public function testFileStorageReadWrite(): void
    {
        $s = new FileStorage(['path' => sys_get_temp_dir() . '/test_fs.json']);
        $s->clear();

        $this->assertNull($s->get('key1'));
        $s->set('key1', ['count' => 1]);
        $this->assertSame(['count' => 1], $s->get('key1'));
        $this->assertTrue($s->has('key1'));
        $this->assertFalse($s->has('key2'));

        $s->delete('key1');
        $this->assertNull($s->get('key1'));

        $s->set('a', 1);
        $s->set('b', 2);
        $this->assertCount(2, $s->all());

        $s->clear();
        $this->assertCount(0, $s->all());
    }

    public function testCacheStorageReadWrite(): void
    {
        if (!function_exists('serialize')) {
            $this->markTestSkipped('serialize not available');
        }

        $s = new \Erikwang2013\Security\Storage\CacheStorage([
            'path' => sys_get_temp_dir(),
            'prefix' => 'test_cs_',
        ]);
        $s->clear();

        $this->assertNull($s->get('key1'));
        $s->set('key1', ['count' => 1]);
        $this->assertSame(['count' => 1], $s->get('key1'));
        $this->assertTrue($s->has('key1'));

        $s->delete('key1');
        $this->assertNull($s->get('key1'));

        $s->clear();
    }

    public function testIpBlacklistWithCacheStorage(): void
    {
        $storage = new \Erikwang2013\Security\Storage\CacheStorage([
            'path' => sys_get_temp_dir(),
            'prefix' => 'test_bl_cache_',
        ]);
        $bl = new IpBlacklist([
            'max_attempts' => 3,
            'window_seconds' => 60,
            'ban_duration_seconds' => 900,
        ], $storage);

        $this->assertFalse($bl->isBanned('10.10.10.10'));

        $bl->record('10.10.10.10');
        $bl->record('10.10.10.10');
        $this->assertFalse($bl->isBanned('10.10.10.10'));

        $result = $bl->record('10.10.10.10'); // 3rd → ban
        $this->assertNotNull($result);
        $this->assertTrue($bl->isBanned('10.10.10.10'));

        $bl->reset();
    }

    /**
     * Sub-threshold counters used to live forever: an attacker rotating IPs
     * grew the store by one key per address, without ever being banned.
     */
    public function testBelowThresholdEntryIsDroppedOnceItsWindowIsGone(): void
    {
        $stale = time() - 3600;
        $this->storage->set('198.51.100.7', [
            'count' => 2, 'first_seen' => $stale, 'last_seen' => $stale, 'banned_until' => 0,
        ]);

        $this->assertNull($this->blacklist->check('198.51.100.7'));
        $this->assertNull($this->storage->get('198.51.100.7'), '窗口过期的计数条目应被删除');
    }

    /**
     * record() used to null the entry when the window elapsed, wiping an
     * active ban along with the counter.
     */
    public function testActiveBanSurvivesTheWindowRollingOver(): void
    {
        $bannedUntil = time() + 600;
        $stale = time() - 3600;
        $this->storage->set('198.51.100.8', [
            'count' => 5, 'first_seen' => $stale, 'last_seen' => $stale, 'banned_until' => $bannedUntil,
        ]);

        $this->blacklist->record('198.51.100.8');

        $entry = $this->storage->get('198.51.100.8');
        $this->assertSame($bannedUntil, $entry['banned_until'], '窗口过期不能提前解除封禁');
    }

    public function testForeignStoredValueIsNotReadAsABan(): void
    {
        $this->storage->set('198.51.100.9', 'not-an-array');

        $this->assertNull($this->blacklist->check('198.51.100.9'));
        $this->assertFalse($this->blacklist->isBanned('198.51.100.9'));
        $this->assertNull($this->blacklist->record('198.51.100.9'), '外来数据不应算作已封禁');
    }

    public function testExpiredBanStartsAFreshCountingWindow(): void
    {
        $this->storage->set('198.51.100.10', [
            'count' => 4,
            'first_seen' => time() - 10,
            'last_seen' => time(),
            'banned_until' => time() - 1,
        ]);

        $result = $this->blacklist->record('198.51.100.10');

        $this->assertNull($result, 'One hit in a new window after an expired ban must not re-ban');
        $entry = $this->storage->get('198.51.100.10');
        $this->assertSame(1, $entry['count']);
        $this->assertSame(0, $entry['banned_until']);
    }
}
