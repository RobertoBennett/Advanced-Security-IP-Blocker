<?php
/**
 * ASB .htaccess, Backup & Nginx Rules Manager.
 *
 * Изолирует всю работу с файлом .htaccess, маркерами безопасности,
 * резервным копированием (до 10 последних копий) и генерацией фрагмента Nginx.
 */

defined('ABSPATH') || exit;

class ASB_Htaccess_Manager {

    const MARKER_IP     = '# IP_BLOCKER_SAFE_MARKER';
    const MARKER_LOGIN  = '# LOGIN_PROTECTION_MARKER';
    const MARKER_FILES  = '# DANGEROUS_FILES_MARKER';
    const MARKER_BOTS   = '# BOT_PROTECTION_MARKER';
    const MARKER_NGINX  = '# NGINX_RULES_MARKER';
    const MARKER_MYIPMS = '# MYIPMS_BLACKLIST_MARKER';

    /** @var string */
    private $htaccess_path;

    /** @var string */
    private $backup_dir;

    /** @var string */
    private $cache_dir;

    /** @var string|null Закешированное содержимое .htaccess на время запроса */
    private $htaccess_cache = null;

    /** @var string[] */
    public $log = [];

    public function __construct($htaccess_path, $backup_dir, $cache_dir) {
        $this->htaccess_path = $htaccess_path;
        $this->backup_dir    = $backup_dir;
        $this->cache_dir     = $cache_dir;
    }

    public function get_htaccess_path() {
        return $this->htaccess_path;
    }

    public function get_backup_dir() {
        return $this->backup_dir;
    }

    public function get_cache_dir() {
        return $this->cache_dir;
    }

    /**
     * Ленивое создание служебных директорий с защитой .htaccess.
     */
    public function ensure_directories() {
        foreach ([$this->backup_dir, $this->cache_dir] as $dir) {
            if (!is_dir($dir)) {
                wp_mkdir_p($dir);
                @file_put_contents($dir . '.htaccess', "Order deny,allow\nDeny from all\n");
            }
        }
    }

    /**
     * Читает .htaccess с кешированием в памяти на время запроса.
     *
     * @param bool $fresh Игнорировать кеш.
     * @return string
     */
    private function read_htaccess($fresh = false) {
        if (!$fresh && $this->htaccess_cache !== null) {
            return $this->htaccess_cache;
        }
        if (!file_exists($this->htaccess_path)) {
            $this->htaccess_cache = '';
            return '';
        }
        $content = @file_get_contents($this->htaccess_path);
        $this->htaccess_cache = ($content !== false) ? $content : '';
        return $this->htaccess_cache;
    }

    /**
     * Записывает .htaccess с блокировкой LOCK_EX и обновляет кеш.
     *
     * @param string $content
     * @return bool
     */
    private function write_htaccess($content) {
        $written = file_put_contents($this->htaccess_path, $content, LOCK_EX);
        if ($written === false) {
            return false;
        }
        $this->htaccess_cache = $content;
        return true;
    }

    /**
     * Удаляет блок между двумя одинаковыми маркерами.
     *
     * @param string $content
     * @param string $marker
     * @return string
     */
    private function strip_marker_block($content, $marker) {
        $quoted = preg_quote($marker, '/');
        return (string) preg_replace('/\n?' . $quoted . '.*?' . $quoted . '/s', '', $content);
    }

    /**
     * Извлекает содержимое блока между маркерами.
     *
     * @param string $marker
     * @return string
     */
    public function extract_marker_block($marker) {
        $ht = $this->read_htaccess();
        if ($ht === '') {
            return '';
        }
        $quoted = preg_quote($marker, '/');
        if (preg_match('/' . $quoted . '(.*?)' . $quoted . '/s', $ht, $m)) {
            return $m[1];
        }
        return '';
    }

    /**
     * Создаёт резервную копию .htaccess и хранит не более 10 последних.
     */
    public function create_backup() {
        $this->ensure_directories();
        if (!file_exists($this->htaccess_path)) {
            return;
        }

        $backup = $this->backup_dir . 'htaccess-' . wp_date('Ymd-His') . '.bak';
        if (@copy($this->htaccess_path, $backup)) {
            $this->log[] = 'Резервная копия создана: ' . basename($backup);
            $files = glob($this->backup_dir . 'htaccess-*.bak');
            if (is_array($files) && count($files) > 10) {
                rsort($files);
                foreach (array_slice($files, 10) as $old) {
                    @unlink($old);
                }
            }
        } else {
            $this->log[] = 'Не удалось создать резервную копию .htaccess';
        }
    }

    /**
     * Восстанавливает последнюю резервную копию .htaccess.
     */
    public function restore_backup() {
        $backups = glob($this->backup_dir . 'htaccess-*.bak');
        if (!empty($backups)) {
            rsort($backups);
            if (@copy($backups[0], $this->htaccess_path)) {
                $this->htaccess_cache = null;
                $this->log[] = 'Восстановлена резервная копия: ' . basename($backups[0]);
            }
        }
    }

    /**
     * Возвращает метку времени последнего бекапа .htaccess.
     *
     * @return string
     */
    public function get_last_backup_label() {
        $backups = glob($this->backup_dir . 'htaccess-*.bak');
        if (empty($backups)) {
            return 'Не создан';
        }
        rsort($backups);
        return wp_date('d.m.Y H:i:s', (int) filemtime($backups[0]));
    }

    /* ----------------------------------------------------------
       Чтение текущих правил
    ---------------------------------------------------------- */

    public function get_current_ips() {
        $block = $this->extract_marker_block(self::MARKER_IP);
        if ($block === '') {
            return '';
        }
        preg_match_all('/deny from ([^\r\n]+)/i', $block, $ips);
        return !empty($ips[1]) ? implode("\n", array_unique(array_map('trim', $ips[1]))) : '';
    }

    public function get_current_login_whitelist() {
        $block = $this->extract_marker_block(self::MARKER_LOGIN);
        if ($block === '') {
            return '';
        }
        preg_match_all('/Allow from ([^\r\n]+)/i', $block, $allows);
        return !empty($allows[1]) ? implode("\n", array_unique(array_map('trim', $allows[1]))) : '';
    }

    public function get_current_protection_settings() {
        $block = $this->extract_marker_block(self::MARKER_LOGIN);
        if ($block === '') {
            return ['wp_login' => false, 'xmlrpc' => false];
        }
        return [
            'wp_login' => strpos($block, 'wp-login.php') !== false,
            'xmlrpc'   => strpos($block, 'xmlrpc.php') !== false,
        ];
    }

    public function get_external_ips_from_htaccess() {
        $block = $this->extract_marker_block(self::MARKER_MYIPMS);
        if ($block === '') {
            return [];
        }
        preg_match_all('/Deny\s+from\s+([^\r\n]+)/i', $block, $matches);
        return !empty($matches[1]) ? array_map('trim', $matches[1]) : [];
    }

    /* ----------------------------------------------------------
       Обновление правил .htaccess
    ---------------------------------------------------------- */

    /**
     * Обновляет правила блокировки IP / CIDR / ASN.
     *
     * @param string   $ips
     * @param callable $asn_resolver Callback function(string $asn): array|false
     * @return true|string
     */
    public function update_ip_rules($ips, callable $asn_resolver) {
        $this->log = [];
        try {
            $this->create_backup();

            $raw_list       = ASB_IP_Helper::parse_lines($ips);
            $original_count = count($raw_list);

            $unique_entries = [];
            foreach ($raw_list as $entry) {
                $unique_entries[ASB_IP_Helper::normalize_entry($entry)] = $entry;
            }
            $ip_list     = array_values($unique_entries);
            $dupes_count = $original_count - count($ip_list);

            $valid      = [];
            $invalid    = [];
            $rules      = [];
            $asn_ranges = [];

            foreach ($ip_list as $entry) {
                if (preg_match('/^AS?(\d+)$/i', $entry, $m)) {
                    $asn = $m[1];
                    if (!ASB_IP_Helper::is_valid_asn($asn)) {
                        $invalid[] = $entry;
                        continue;
                    }
                    $this->log[] = "Обрабатываем ASN AS{$asn}";
                    $ranges = call_user_func($asn_resolver, $asn);
                    if (!empty($ranges)) {
                        foreach ($ranges as $r) {
                            $rules[]      = "deny from {$r}";
                            $asn_ranges[] = $r;
                        }
                        $this->log[] = "ASN AS{$asn}: добавлено " . count($ranges) . ' диапазонов';
                        $valid[]     = $entry;
                    } else {
                        $invalid[] = $entry;
                    }
                } elseif (strpos($entry, '/') !== false) {
                    if (ASB_IP_Helper::is_valid_cidr($entry)) {
                        $rules[] = "deny from {$entry}";
                        $valid[] = $entry;
                    } else {
                        $invalid[] = $entry;
                    }
                } elseif (filter_var($entry, FILTER_VALIDATE_IP)) {
                    $rules[] = "deny from {$entry}";
                    $valid[] = $entry;
                } else {
                    $invalid[] = $entry;
                }
            }

            if (!empty($invalid)) {
                $this->log[] = 'Некорректные записи: ' . implode(', ', $invalid);
            }

            $htaccess = $this->strip_marker_block($this->read_htaccess(true), self::MARKER_IP);

            if (!empty($rules)) {
                $rules    = array_unique($rules);
                $block    = "\n" . self::MARKER_IP . "\n" . implode("\n", $rules) . "\n" . self::MARKER_IP . "\n";
                $htaccess = $block . $htaccess;
                $this->log[] = 'Добавлено правил: ' . count($rules)
                    . ' (записей: ' . count($valid)
                    . ', ASN-диапазонов: ' . count(array_unique($asn_ranges)) . ')';
                if ($dupes_count > 0) {
                    $this->log[] = "Удалено дублей: {$dupes_count}";
                }
            } else {
                $this->log[] = 'Все правила IP удалены';
            }

            if (!$this->write_htaccess($htaccess)) {
                throw new Exception('Не удалось записать в .htaccess');
            }

            $this->log[] = 'Настройки IP успешно сохранены';
            return true;
        } catch (Exception $e) {
            $this->restore_backup();
            $this->log[] = 'Ошибка: ' . $e->getMessage() . ' – восстановлена резервная копия';
            return $e->getMessage();
        }
    }

    /**
     * Обновляет защиту wp-login.php и xmlrpc.php по белому списку.
     *
     * @param string   $whitelist_ips
     * @param bool     $protect_wp_login
     * @param bool     $protect_xmlrpc
     * @param callable $asn_resolver
     * @return true|string
     */
    public function update_login_protection($whitelist_ips, $protect_wp_login, $protect_xmlrpc, callable $asn_resolver) {
        $this->log = [];
        try {
            $this->create_backup();
            $htaccess = $this->strip_marker_block($this->read_htaccess(true), self::MARKER_LOGIN);

            if (!$protect_wp_login && !$protect_xmlrpc) {
                $this->log[] = 'Защита wp-login и xmlrpc отключена';
                if (!$this->write_htaccess($htaccess)) {
                    throw new Exception('Не удалось записать в .htaccess');
                }
                $this->log[] = 'Настройки сохранены';
                return true;
            }

            $ip_list = array_unique(ASB_IP_Helper::parse_lines($whitelist_ips));
            if (empty($ip_list)) {
                $this->log[] = 'Белый список пуст – защита не будет работать';
                return 'Необходимо указать хотя бы один IP/ASN в белом списке';
            }

            $files_to_protect = [];
            if ($protect_wp_login) {
                $files_to_protect[] = 'wp-login.php';
            }
            if ($protect_xmlrpc) {
                $files_to_protect[] = 'xmlrpc.php';
            }

            $rules = [];
            foreach ($files_to_protect as $file) {
                $rules[] = "<Files \"{$file}\">";
                $rules[] = 'Order Deny,Allow';
                $rules[] = 'Deny from all';

                foreach ($ip_list as $entry) {
                    $added = false;
                    if (preg_match('/^AS?(\d+)$/i', $entry, $m)) {
                        $ranges = call_user_func($asn_resolver, $m[1]);
                        if (!empty($ranges)) {
                            foreach ($ranges as $r) {
                                $rules[] = "Allow from {$r}";
                            }
                            $added = true;
                            $this->log[] = "ASN AS{$m[1]} добавлен в whitelist для {$file}";
                        }
                    } elseif (strpos($entry, '/') !== false) {
                        if (ASB_IP_Helper::is_valid_cidr($entry)) {
                            $rules[] = "Allow from {$entry}";
                            $added   = true;
                        }
                    } elseif (filter_var($entry, FILTER_VALIDATE_IP)) {
                        $rules[] = "Allow from {$entry}";
                        $added   = true;
                    } elseif (preg_match('/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/', $entry, $m)) {
                        $rules[] = "Allow from {$m[1]} {$m[2]}";
                        $added   = true;
                    } elseif (preg_match('/^(\d{1,3}\.){1,3}\d{0,3}$/', $entry)) {
                        $rules[] = "Allow from {$entry}";
                        $added   = true;
                    }

                    if (!$added) {
                        $this->log[] = "Запись в whitelist пропущена (невалидна): {$entry}";
                    }
                }

                $rules[] = '</Files>';
                $rules[] = '';
            }

            if (end($rules) === '') {
                array_pop($rules);
            }

            $block    = "\n" . self::MARKER_LOGIN . "\n" . implode("\n", $rules) . "\n" . self::MARKER_LOGIN . "\n";
            $htaccess = $block . $htaccess;

            if (!$this->write_htaccess($htaccess)) {
                throw new Exception('Не удалось записать в .htaccess');
            }

            $this->log[] = 'Защита wp-login/xmlrpc успешно обновлена';
            return true;
        } catch (Exception $e) {
            $this->restore_backup();
            $this->log[] = 'Ошибка: ' . $e->getMessage();
            return $e->getMessage();
        }
    }

    /**
     * Обновляет блокировку опасных файлов и масок.
     *
     * @param string $dangerous_files
     * @return true|string
     */
    public function update_file_protection($dangerous_files) {
        $this->log = [];
        try {
            $this->create_backup();
            $htaccess = $this->strip_marker_block($this->read_htaccess(true), self::MARKER_FILES);
            $files    = array_unique(ASB_IP_Helper::parse_lines($dangerous_files));

            if (!empty($files)) {
                $escaped = array_map(static function ($f) {
                    return str_replace('\*', '.*', preg_quote($f, '/'));
                }, $files);
                $rules = [
                    '<FilesMatch "(' . implode('|', $escaped) . ')$">',
                    'Order Allow,Deny',
                    'Deny from all',
                    '</FilesMatch>',
                ];
                $block    = "\n" . self::MARKER_FILES . "\n" . implode("\n", $rules) . "\n" . self::MARKER_FILES . "\n";
                $htaccess = $block . $htaccess;
                $this->log[] = 'Блокировка файлов настроена для ' . count($files) . ' записей';
            } else {
                $this->log[] = 'Блокировка файлов отключена';
            }

            if (!$this->write_htaccess($htaccess)) {
                throw new Exception('Не удалось записать в .htaccess');
            }
            $this->log[] = 'Настройки файловой защиты сохранены';
            return true;
        } catch (Exception $e) {
            $this->restore_backup();
            $this->log[] = 'Ошибка: ' . $e->getMessage();
            return $e->getMessage();
        }
    }

    /**
     * Обновляет правила блокировки ботов по User-Agent.
     *
     * @param string $blocked_bots
     * @return true|string
     */
    public function update_bot_protection($blocked_bots) {
        $this->log = [];
        try {
            $this->create_backup();
            $htaccess = $this->strip_marker_block($this->read_htaccess(true), self::MARKER_BOTS);
            $raw      = trim((string) $blocked_bots);

            if ($raw !== '') {
                $list    = array_unique(array_filter(array_map('trim', explode('|', $raw))));
                $cleaned = [];
                foreach ($list as $bot) {
                    $bot = preg_replace('/["\'\\\\]/', '', $bot);
                    if (strlen($bot) > 1) {
                        $cleaned[] = preg_quote($bot, '/');
                    }
                }

                if (empty($cleaned)) {
                    $this->log[] = 'Все User-Agent оказались некорректными';
                } else {
                    $chunks = array_chunk($cleaned, 100);
                    $rules  = [];
                    foreach ($chunks as $i => $grp) {
                        $rules[] = 'SetEnvIfNoCase User-Agent "' . implode('|', $grp) . '" block_bot' . ($i ? ('_' . $i) : '');
                    }
                    $rules[] = '';
                    $rules[] = '<Limit GET POST HEAD>';
                    $rules[] = '    Order Allow,Deny';
                    $rules[] = '    Allow from all';
                    foreach (array_keys($chunks) as $i) {
                        $rules[] = '    Deny from env=block_bot' . ($i ? ('_' . $i) : '');
                    }
                    $rules[] = '</Limit>';

                    $block    = "\n" . self::MARKER_BOTS . "\n" . implode("\n", $rules) . "\n" . self::MARKER_BOTS . "\n";
                    $htaccess = $block . $htaccess;
                    $this->log[] = 'Блокировка ботов настроена для ' . count($cleaned) . ' User-Agent в ' . count($chunks) . ' группах';
                }
            } else {
                $this->log[] = 'Защита от ботов отключена';
            }

            if (!$this->write_htaccess($htaccess)) {
                throw new Exception('Не удалось записать в .htaccess');
            }
            $this->log[] = 'Настройки ботов сохранены';
            return true;
        } catch (Exception $e) {
            $this->restore_backup();
            $this->log[] = 'Ошибка: ' . $e->getMessage();
            return $e->getMessage();
        }
    }

    /**
     * Обновляет блок внешних чёрных списков в .htaccess.
     *
     * @param string $content
     * @return true
     * @throws Exception
     */
    public function update_external_block($content) {
        if (!file_exists($this->htaccess_path)) {
            @file_put_contents($this->htaccess_path, "# WordPress\n");
        }
        if (!is_writable($this->htaccess_path)) {
            @chmod($this->htaccess_path, 0644);
            if (!is_writable($this->htaccess_path)) {
                throw new Exception('.htaccess недоступен для записи');
            }
        }

        $this->create_backup();
        $htaccess = $this->read_htaccess(true);
        $htaccess = $this->strip_marker_block($htaccess, self::MARKER_MYIPMS);

        $block  = "\n" . self::MARKER_MYIPMS . "\n";
        $block .= '# External Blacklists Auto Update (' . current_time('mysql') . ")\n";
        $block .= $content;
        $block .= "\n" . self::MARKER_MYIPMS . "\n";

        if (strpos($htaccess, 'RewriteEngine On') !== false) {
            $htaccess = preg_replace_callback(
                '/(RewriteEngine On\s*)/',
                static function ($matches) use ($block) {
                    return $matches[1] . "\n" . $block;
                },
                $htaccess,
                1
            );
        } else {
            $htaccess = $block . $htaccess;
        }

        if (!$this->write_htaccess($htaccess)) {
            $this->restore_backup();
            throw new Exception('Не удалось записать в .htaccess');
        }

        $this->log[] = '.htaccess успешно обновлён (' . size_format(strlen($htaccess)) . ')';
        return true;
    }

    /**
     * Удаляет маркер внешних чёрных списков из .htaccess.
     */
    public function remove_external_block() {
        if (!file_exists($this->htaccess_path) || !is_readable($this->htaccess_path) || !is_writable($this->htaccess_path)) {
            return;
        }
        $htaccess = $this->read_htaccess(true);
        $updated  = $this->strip_marker_block($htaccess, self::MARKER_MYIPMS);
        if ($updated !== $htaccess) {
            $this->write_htaccess($updated);
            $this->log[] = 'Правила внешних списков удалены из .htaccess';
        }
    }

    /**
     * Генерирует и записывает Nginx-конфигурацию в wp-content/asb_nginx.conf.
     *
     * @return bool
     */
    public function write_nginx_rules_file() {
        $rules = [];
        foreach (ASB_IP_Helper::parse_lines($this->get_current_ips()) as $ip) {
            $rules[] = "deny {$ip};";
        }
        if (get_option('asb_rate_limit_enabled')) {
            $rules[] = 'limit_req_zone $binary_remote_addr zone=asb:10m rate=30r/s;';
            $rules[] = 'limit_req zone=asb burst=10 nodelay;';
        }
        return @file_put_contents(WP_CONTENT_DIR . '/asb_nginx.conf', implode("\n", $rules), LOCK_EX) !== false;
    }

    /**
     * Удаляет сгенерированный файл Nginx.
     */
    public function remove_nginx_rules_file() {
        $file = WP_CONTENT_DIR . '/asb_nginx.conf';
        if (file_exists($file)) {
            @unlink($file);
        }
    }

    /**
     * Полная очистка всех маркеров плагина в .htaccess (для uninstall).
     */
    public static function strip_all_markers($htaccess_path) {
        if (!file_exists($htaccess_path) || !is_writable($htaccess_path)) {
            return;
        }
        $markers = [
            self::MARKER_IP,
            self::MARKER_LOGIN,
            self::MARKER_FILES,
            self::MARKER_BOTS,
            self::MARKER_NGINX,
            self::MARKER_MYIPMS,
        ];
        $content = @file_get_contents($htaccess_path);
        if ($content === false) {
            return;
        }
        foreach ($markers as $marker) {
            $quoted  = preg_quote($marker, '/');
            $content = (string) preg_replace('/\n?' . $quoted . '.*?' . $quoted . '/s', '', $content);
        }
        @file_put_contents($htaccess_path, $content, LOCK_EX);
    }
}
