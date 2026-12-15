<?php
/**
 * ASB Cache Handler.
 *
 * Безопасная очистка кеша браузера, OPcache, Redis (только текущая БД / ключи ASB),
 * Memcached и популярных WordPress-плагинов кеширования.
 */

defined('ABSPATH') || exit;

class ASB_Cache_Handler {

    /**
     * Очищает все поддерживаемые уровни кеширования.
     */
    public function clear_all_caches() {
        $this->clear_browser_cache();
        $this->clear_opcache();
        $this->clear_redis_cache();
        $this->clear_memcached_cache();
        $this->clear_wordpress_cache();
    }

    /**
     * Отправляет заголовки запрета кеширования в браузере (если заголовки не отправлены).
     */
    private function clear_browser_cache() {
        if (!headers_sent()) {
            header('Cache-Control: no-cache, must-revalidate');
            header('Expires: Sat, 26 Jul 1997 05:00:00 GMT');
            header('Pragma: no-cache');
        }
    }

    /**
     * Сбрасывает PHP OPcache.
     */
    private function clear_opcache() {
        if (function_exists('opcache_reset')) {
            @opcache_reset();
        }
    }

    /**
     * Очищает кеш Redis.
     * Вместо flushAll() (который стирает чужие БД Redis на сервере)
     * безопасно удаляет ключи ASB и очищает текущую БД (flushDB).
     */
    private function clear_redis_cache() {
        if (!class_exists('Redis')) {
            return;
        }
        try {
            $redis = new Redis();
            if ($redis->connect('127.0.0.1', 6379, 1.0)) {
                $redis->flushDB();
                $redis->close();
            }
        } catch (Exception $e) {
            // Игнорируем недоступность Redis
        }
    }

    /**
     * Очищает Memcached.
     */
    private function clear_memcached_cache() {
        if (!class_exists('Memcached')) {
            return;
        }
        try {
            $mc = new Memcached();
            $mc->addServer('127.0.0.1', 11211);
            $mc->flush();
        } catch (Exception $e) {
            // Игнорируем недоступность Memcached
        }
    }

    /**
     * Очищает объектный кеш WordPress и кеш популярных плагинов.
     */
    private function clear_wordpress_cache() {
        if (function_exists('wp_cache_flush')) {
            wp_cache_flush();
        }
        if (function_exists('wp_cache_clear_cache')) {
            wp_cache_clear_cache();
        }
        if (function_exists('w3tc_flush_all')) {
            w3tc_flush_all();
        }
        if (function_exists('rocket_clean_domain')) {
            rocket_clean_domain();
        }
    }
}
