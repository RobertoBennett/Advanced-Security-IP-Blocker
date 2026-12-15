<?php
/**
 * ASB IP, CIDR, ASN & Fast Sorted File Lookup Helper.
 *
 * Все методы чистые или используют мемоизацию в рамках запроса,
 * что исключает повторный парсинг и аллокации памяти.
 */

defined('ABSPATH') || exit;

class ASB_IP_Helper {

    /**
     * Кешированный IP текущего посетителя на время HTTP-запроса.
     *
     * @var string|null
     */
    private static $cached_user_ip = null;

    /**
     * Разбивает многострочную строку на очищенный массив уникальных непустых записей.
     *
     * @param string $raw
     * @return string[]
     */
    public static function parse_lines($raw) {
        $raw = (string) $raw;
        if ($raw === '') {
            return [];
        }
        $lines = preg_split('/\r\n|\r|\n/', $raw);
        if (!is_array($lines)) {
            return [];
        }
        $result = [];
        foreach ($lines as $line) {
            $trimmed = trim($line);
            if ($trimmed !== '') {
                $result[] = $trimmed;
            }
        }
        return $result;
    }

    /**
     * Определяет реальный IP-адрес клиента с учётом Cloudflare и прокси.
     * Результат кешируется в памяти на время запроса.
     *
     * @return string
     */
    public static function get_user_ip() {
        if (self::$cached_user_ip !== null) {
            return self::$cached_user_ip;
        }

        if (!empty($_SERVER['HTTP_CF_CONNECTING_IP']) && filter_var($_SERVER['HTTP_CF_CONNECTING_IP'], FILTER_VALIDATE_IP)) {
            self::$cached_user_ip = $_SERVER['HTTP_CF_CONNECTING_IP'];
            return self::$cached_user_ip;
        }

        foreach (['HTTP_X_FORWARDED_FOR', 'HTTP_CLIENT_IP', 'REMOTE_ADDR'] as $header) {
            if (empty($_SERVER[$header])) {
                continue;
            }
            foreach (explode(',', $_SERVER[$header]) as $candidate) {
                $candidate = trim($candidate);
                if (filter_var($candidate, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                    self::$cached_user_ip = $candidate;
                    return self::$cached_user_ip;
                }
            }
        }

        self::$cached_user_ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        return self::$cached_user_ip;
    }

    /**
     * Сброс кеша IP (полезно для тестов и CLI).
     */
    public static function reset_ip_cache() {
        self::$cached_user_ip = null;
    }

    /**
     * Проверяет валидность CIDR (IPv4 и IPv6).
     *
     * @param string $entry
     * @return bool
     */
    public static function is_valid_cidr($entry) {
        if (strpos($entry, '/') === false) {
            return false;
        }
        $parts = explode('/', $entry, 2);
        $ip    = trim($parts[0]);
        $mask  = trim($parts[1]);

        if (!ctype_digit($mask)) {
            return false;
        }

        $mask_int = (int) $mask;
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $mask_int >= 0 && $mask_int <= 32;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return $mask_int >= 0 && $mask_int <= 128;
        }
        return false;
    }

    /**
     * Проверяет валидность номера ASN (32-bit unsigned).
     *
     * @param string $asn
     * @return bool
     */
    public static function is_valid_asn($asn) {
        $num = str_ireplace('AS', '', trim((string) $asn));
        return ctype_digit($num) && (int) $num > 0 && (int) $num < 4294967296;
    }

    /**
     * Проверяет валидность записи IP / CIDR / ASN.
     *
     * @param string $entry
     * @return bool
     */
    public static function is_valid_entry($entry) {
        $entry = trim((string) $entry);
        if ($entry === '') {
            return false;
        }
        if (filter_var($entry, FILTER_VALIDATE_IP)) {
            return true;
        }
        if (strpos($entry, '/') !== false) {
            return self::is_valid_cidr($entry);
        }
        if (preg_match('/^AS?(\d+)$/i', $entry, $m)) {
            return self::is_valid_asn($m[1]);
        }
        return false;
    }

    /**
     * Нормализует запись IP / CIDR / ASN для дедупликации и сравнения.
     *
     * @param string $entry
     * @return string
     */
    public static function normalize_entry($entry) {
        $entry = trim((string) $entry);
        if (preg_match('/^AS?(\d+)$/i', $entry, $m)) {
            return 'AS' . $m[1];
        }
        if (strpos($entry, '/') !== false) {
            list($ip, $mask) = explode('/', $entry, 2);
            $mask = (int) $mask;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                return $ip . '/' . max(0, min(32, $mask));
            }
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                return strtolower($ip) . '/' . max(0, min(128, $mask));
            }
        }
        if (filter_var($entry, FILTER_VALIDATE_IP)) {
            return strtolower($entry);
        }
        return $entry;
    }

    /**
     * Определяет тип записи: IP, CIDR, ASN или UNKNOWN.
     *
     * @param string $entry
     * @return string
     */
    public static function get_entry_type($entry) {
        $entry = trim((string) $entry);
        if (preg_match('/^AS?(\d+)$/i', $entry)) {
            return 'ASN';
        }
        if (strpos($entry, '/') !== false) {
            return 'CIDR';
        }
        if (filter_var($entry, FILTER_VALIDATE_IP)) {
            return 'IP';
        }
        return 'UNKNOWN';
    }

    /**
     * Проверяет безопасность IP/CIDR из внешнего источника
     * (исключает локальные/приватные сети и опасно широкие маски).
     *
     * @param string $entry
     * @return string|false
     */
    public static function sanitize_external_entry($entry) {
        $entry = trim((string) $entry);
        if ($entry === '') {
            return false;
        }

        if (strpos($entry, '/') !== false) {
            if (!self::is_valid_cidr($entry)) {
                return false;
            }
            list($subnet, $mask) = explode('/', $entry, 2);
            $mask_int = (int) $mask;

            if (!filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
                return false;
            }
            if (filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && $mask_int < 8) {
                return false;
            }
            if (filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && $mask_int < 16) {
                return false;
            }
            return strtolower($subnet) . '/' . $mask_int;
        }

        if (filter_var($entry, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return strtolower($entry);
        }

        return false;
    }

    /**
     * Проверяет принадлежность IPv4/IPv6 адреса к CIDR-подсети (PHP 7.4–8.4 safe).
     *
     * @param string $ip
     * @param string $cidr
     * @return bool
     */
    public static function ip_in_cidr($ip, $cidr) {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        if (strpos($cidr, '/') === false) {
            return strcasecmp($ip, $cidr) === 0;
        }

        list($subnet, $mask) = explode('/', $cidr, 2);
        $mask = trim($mask);
        if (!filter_var($subnet, FILTER_VALIDATE_IP) || !ctype_digit($mask)) {
            return false;
        }
        $mask_int = (int) $mask;

        // IPv4
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if ($mask_int < 0 || $mask_int > 32) {
                return false;
            }
            if ($mask_int === 0) {
                return true;
            }
            $ip_long     = ip2long($ip);
            $subnet_long = ip2long($subnet);
            $mask_long   = -1 << (32 - $mask_int);
            return ($ip_long & $mask_long) === ($subnet_long & $mask_long);
        }

        // IPv6
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && filter_var($subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            if ($mask_int < 0 || $mask_int > 128) {
                return false;
            }
            if ($mask_int === 0) {
                return true;
            }
            $ip_bin     = @inet_pton($ip);
            $subnet_bin = @inet_pton($subnet);
            if ($ip_bin === false || $subnet_bin === false) {
                return false;
            }

            $mask_bytes     = intdiv($mask_int, 8);
            $mask_remainder = $mask_int % 8;

            if ($mask_bytes > 0 && strncmp($ip_bin, $subnet_bin, $mask_bytes) !== 0) {
                return false;
            }
            if ($mask_remainder > 0 && $mask_bytes < strlen($ip_bin)) {
                $bitmask = 0xFF << (8 - $mask_remainder);
                return (ord($ip_bin[$mask_bytes]) & $bitmask) === (ord($subnet_bin[$mask_bytes]) & $bitmask);
            }
            return true;
        }

        return false;
    }

    /**
     * Быстрый бинарный поиск строки в отсортированном текстовом файле.
     * Сложность: O(log N) по времени и O(1) по памяти (~4 КБ даже для 200 000+ записей).
     *
     * Если файл не имеет маркера сортировки (`#ASB_SORTED`), выполняется
     * безопасный потоковый поиск построчно без загрузки всего файла в RAM.
     *
     * @param string $file_path Путь к файлу.
     * @param string $needle    Искомая нормализованная строка (lowercase, без \n).
     * @return bool
     */
    public static function file_contains_line($file_path, $needle) {
        if ($needle === '' || !file_exists($file_path) || !is_readable($file_path)) {
            return false;
        }

        $size = @filesize($file_path);
        if (!$size) {
            return false;
        }

        $fp = @fopen($file_path, 'rb');
        if (!$fp) {
            return false;
        }

        $first_line = fgets($fp);
        if ($first_line === false) {
            fclose($fp);
            return false;
        }

        $first_trimmed = trim($first_line);
        if ($first_trimmed === $needle) {
            fclose($fp);
            return true;
        }

        // Если файл отсортирован плагином — используем O(log N) бинарный поиск
        if ($first_trimmed === '#ASB_SORTED') {
            $low  = ftell($fp);
            $high = $size;

            while ($low < $high) {
                $mid = (int) floor(($low + $high) / 2);
                fseek($fp, $mid);

                // Пропускаем неполную строку, если попали в середину строки
                if ($mid > $low) {
                    fgets($fp);
                }

                $line_start = ftell($fp);
                if ($line_start >= $high) {
                    // В правой половине нет начала новой строки — сдвигаем верхнюю границу
                    $high = $mid;
                    continue;
                }

                $line = fgets($fp);
                if ($line === false) {
                    $high = $mid;
                    continue;
                }

                $val = trim($line);
                $cmp = strcmp($val, $needle);

                if ($cmp === 0) {
                    fclose($fp);
                    return true;
                }

                if ($cmp < 0) {
                    $low = ftell($fp);
                } else {
                    $high = $mid;
                }
            }

            // Финальная проверка первой строки в оставшемся узком диапазоне
            fseek($fp, $low);
            $last = fgets($fp);
            fclose($fp);
            return ($last !== false && trim($last) === $needle);
        }

        // Fallback для старых неотсортированных файлов (потоковое чтение O(1) RAM)
        while (($line = fgets($fp)) !== false) {
            if (trim($line) === $needle) {
                fclose($fp);
                return true;
            }
        }

        fclose($fp);
        return false;
    }

    /**
     * Записывает отсортированный список строк с маркером `#ASB_SORTED` атомарно через временный файл.
     *
     * @param string   $file_path
     * @param string[] $entries
     * @return bool
     */
    public static function write_sorted_file($file_path, array $entries) {
        sort($entries, SORT_STRING);
        $content  = "#ASB_SORTED\n" . implode("\n", $entries) . (empty($entries) ? '' : "\n");
        $tmp_file = $file_path . '.tmp.' . uniqid('', true);

        if (@file_put_contents($tmp_file, $content, LOCK_EX) === false) {
            return false;
        }
        if (!@rename($tmp_file, $file_path)) {
            @unlink($tmp_file);
            return @file_put_contents($file_path, $content, LOCK_EX) !== false;
        }
        return true;
    }
}
