<?php
/**
 * ASB External IP Blacklists Manager.
 *
 * Управляет каталогом из 12 внешних баз (Myip.ms, Blocklist.de, Spamhaus,
 * FireHOL, Abuse.ch, CINSscore, StopForumSpam, Tor и др.), загрузкой,
 * локальным кешем, WP-Cron и O(log N) бинарным поиском в режиме WP Blocking.
 */

defined('ABSPATH') || exit;

class ASB_External_Lists {

    const CRON_HOOK = 'asb_myipms_update_event';

    /** @var ASB_Htaccess_Manager */
    private $htaccess;

    /** @var string */
    private $list_file;

    /** @var string */
    private $cidr_file;

    /** @var string[] */
    public $log = [];

    public function __construct(ASB_Htaccess_Manager $htaccess, $list_file, $cidr_file) {
        $this->htaccess  = $htaccess;
        $this->list_file = $list_file;
        $this->cidr_file = $cidr_file;
    }

    /**
     * Каталог всех доступных внешних источников подозрительных IP.
     *
     * @return array<string, array<string, mixed>>
     */
    public function get_catalog() {
        return [
            'myipms' => [
                'name'        => 'Myip.ms Blacklist',
                'description' => 'Известные вредоносные IP, сканеры и спам-боты (основной + пользовательский списки).',
                'urls'        => [
                    'https://myip.ms/files/blacklist/htaccess/latest_blacklist.txt',
                    'https://myip.ms/files/blacklist/htaccess/latest_blacklist_users_submitted.txt',
                ],
                'format'      => 'myipms',
                'type_badge'  => 'IPv4 / IPv6',
                'recommended' => true,
            ],
            'blocklist_de_apache' => [
                'name'        => 'Blocklist.de — Apache / HTTP',
                'description' => 'IP-адреса, замеченные в атаках на веб-серверы и эксплуатации уязвимостей за последние 48 часов.',
                'urls'        => ['https://lists.blocklist.de/lists/apache.txt'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4 / IPv6',
                'recommended' => true,
            ],
            'blocklist_de_bruteforce' => [
                'name'        => 'Blocklist.de — Brute-Force Login',
                'description' => 'IP-адреса, выполняющие массовый подбор паролей к WordPress, Joomla и другим CMS.',
                'urls'        => ['https://lists.blocklist.de/lists/bruteforcelogin.txt'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4 / IPv6',
                'recommended' => true,
            ],
            'spamhaus_drop' => [
                'name'        => 'Spamhaus DROP (IPv4)',
                'description' => 'Перехваченные и вредоносные CIDR-подсети с высочайшей точностью (минимум ложных срабатываний).',
                'urls'        => ['https://www.spamhaus.org/drop/drop.txt'],
                'format'      => 'spamhaus',
                'type_badge'  => 'IPv4 CIDR',
                'recommended' => true,
            ],
            'spamhaus_dropv6' => [
                'name'        => 'Spamhaus DROPv6 (IPv6)',
                'description' => 'Подтверждённые вредоносные IPv6-подсети от проекта Spamhaus.',
                'urls'        => ['https://www.spamhaus.org/drop/dropv6.txt'],
                'format'      => 'spamhaus',
                'type_badge'  => 'IPv6 CIDR',
                'recommended' => true,
            ],
            'feodo_tracker' => [
                'name'        => 'Abuse.ch Feodo Tracker',
                'description' => 'Активные C2-серверы ботнетов и вредоносной инфраструктуры.',
                'urls'        => ['https://feodotracker.abuse.ch/downloads/ipblocklist.txt'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4',
                'recommended' => true,
            ],
            'cinsscore' => [
                'name'        => 'CINS Army (CI-Badguys)',
                'description' => 'Активные сканеры, парсеры и атакующие узлы по данным сенсоров CINSscore.',
                'urls'        => ['https://cinsscore.com/list/ci-badguys.txt'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4',
                'recommended' => true,
            ],
            'emerging_threats' => [
                'name'        => 'Emerging Threats Compromised IPs',
                'description' => 'База скомпрометированных серверов, участвующих в автоматизированных атаках.',
                'urls'        => ['https://rules.emergingthreats.net/blockrules/compromised-ips.txt'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4',
                'recommended' => true,
            ],
            'firehol_l1' => [
                'name'        => 'FireHOL Level 1',
                'description' => 'Агрегированный список наиболее опасных подсетей и IP (автоматически фильтруются локальные RFC1918).',
                'urls'        => ['https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4 / CIDR',
                'recommended' => true,
            ],
            'greensnow' => [
                'name'        => 'GreenSnow Blacklist',
                'description' => 'Обновляемая база источников сканирования портов, брутфорса и веб-атак.',
                'urls'        => ['https://blocklist.greensnow.co/greensnow.txt'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4',
                'recommended' => true,
            ],
            'stopforumspam' => [
                'name'        => 'StopForumSpam (7 дней)',
                'description' => 'Спам-боты, атакующие формы регистрации, комментариев и обратной связи.',
                'urls'        => ['https://www.stopforumspam.com/downloads/listed_ip_7.txt'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4',
                'recommended' => true,
            ],
            'tor_exit' => [
                'name'        => 'Tor Exit Nodes (Опционально)',
                'description' => 'Выходные узлы сети Tor. Включайте только если нужно закрыть доступ через Tor.',
                'urls'        => ['https://check.torproject.org/torbulkexitlist'],
                'format'      => 'ip_only',
                'type_badge'  => 'IPv4',
                'recommended' => false,
            ],
        ];
    }

    /**
     * Список активных ключей источников.
     *
     * @return string[]
     */
    public function get_enabled_sources() {
        $catalog = $this->get_catalog();
        $saved   = get_option('asb_blacklist_sources', ['myipms']);
        if (!is_array($saved)) {
            $saved = ['myipms'];
        }
        return array_values(array_intersect($saved, array_keys($catalog)));
    }

    /**
     * Планирует или снимает CRON-задачу обновления внешних списков.
     */
    public function schedule_cron() {
        wp_clear_scheduled_hook(self::CRON_HOOK);
        if (get_option('asb_myipms_enabled', '0') !== '1') {
            return;
        }
        $schedule = (string) get_option('asb_myipms_schedule', 'hourly');
        if (!in_array($schedule, ['hourly', 'twicedaily', 'daily'], true)) {
            $schedule = 'hourly';
        }
        wp_schedule_event(time() + 60, $schedule, self::CRON_HOOK);
    }

    private function get_source_cache_file($source_key) {
        $safe = preg_replace('/[^a-z0-9_\-]/i', '', (string) $source_key);
        return $this->htaccess->get_cache_dir() . 'ext_source_' . $safe . '.txt';
    }

    /**
     * Разбирает сырое содержимое внешнего фида в массив валидных IP / CIDR.
     *
     * @param string $content
     * @param string $format
     * @return string[]
     */
    private function parse_feed($content, $format = 'ip_only') {
        $unique = [];
        $lines  = preg_split('/\r\n|\r|\n/', (string) $content);
        if (!is_array($lines)) {
            return [];
        }

        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || $line[0] === ';' || strpos($line, '//') === 0) {
                continue;
            }
            if (strpos($line, '<') !== false || strpos($line, '>') !== false) {
                continue;
            }

            $candidate = '';
            if ($format === 'myipms') {
                if (preg_match('/^Deny\s+from\s+([0-9a-fA-F\.\/:]+)/i', $line, $m)) {
                    $candidate = $m[1];
                } elseif (preg_match('/^([0-9a-fA-F\.\/:]+)(?:\s+#.*)?$/', $line, $m)) {
                    $candidate = $m[1];
                }
            } elseif ($format === 'spamhaus') {
                if (preg_match('/^([0-9a-fA-F\.\/:]+)\s*;/', $line, $m)) {
                    $candidate = $m[1];
                }
            } elseif (preg_match('/^([0-9a-fA-F\.\/:]+)/', $line, $m)) {
                $candidate = $m[1];
            }

            if ($candidate !== '') {
                $clean = ASB_IP_Helper::sanitize_external_entry($candidate);
                if ($clean !== false) {
                    $unique[$clean] = true;
                }
            }
        }

        return array_keys($unique);
    }

    /**
     * Обновляет внешние чёрные списки (все выбранные или один источник).
     *
     * @param string[]    $whitelist_ips
     * @param string|null $single_source
     * @param array|null  $override_sources
     * @param bool        $force
     * @return true|string
     */
    public function update(array $whitelist_ips, $single_source = null, $override_sources = null, $force = false) {
        if (!$force && get_option('asb_myipms_enabled', '0') !== '1') {
            return 'Обновление внешних списков отключено в настройках';
        }

        $this->htaccess->ensure_directories();
        $this->log = [];
        $mode      = (string) get_option('asb_myipms_mode', 'htaccess');
        $catalog   = $this->get_catalog();

        $enabled = is_array($override_sources)
            ? array_values(array_intersect($override_sources, array_keys($catalog)))
            : $this->get_enabled_sources();

        if ($single_source && isset($catalog[$single_source]) && !in_array($single_source, $enabled, true)) {
            $enabled[] = $single_source;
        }

        if (empty($enabled)) {
            $this->clean_rules(false);
            update_option('asb_myipms_last_count', 0);
            $this->log[] = 'Не выбран ни один источник — правила внешних списков очищены.';
            return true;
        }

        $this->log[]  = 'Запуск обновления внешних списков (Режим: ' . $mode . ') в ' . current_time('mysql');
        $to_fetch     = ($single_source && isset($catalog[$single_source])) ? [$single_source] : $enabled;
        $source_stats = get_option('asb_blacklist_source_stats', []);
        if (!is_array($source_stats)) {
            $source_stats = [];
        }

        foreach ($to_fetch as $key) {
            $meta        = $catalog[$key];
            $source_ips  = [];
            $this->log[] = 'Источник: ' . $meta['name'];

            foreach ($meta['urls'] as $url) {
                $raw = ASB_Http_Client::get($url, ['timeout' => 25]);
                if ($raw !== false) {
                    $parsed = $this->parse_feed($raw, $meta['format']);
                    if (!empty($parsed)) {
                        foreach ($parsed as $p) {
                            $source_ips[$p] = true;
                        }
                        $this->log[] = '  ✓ Загружено из ' . wp_parse_url($url, PHP_URL_HOST) . ': ' . count($parsed) . ' записей';
                    } else {
                        $this->log[] = '  ✗ Ответ получен, но валидных IP не найдено (' . $url . ')';
                    }
                } else {
                    $this->log[] = '  ✗ Не удалось загрузить ' . $url;
                }
            }

            $cache_file = $this->get_source_cache_file($key);
            if (!empty($source_ips)) {
                $list = array_keys($source_ips);
                @file_put_contents($cache_file, implode("\n", $list), LOCK_EX);
                $source_stats[$key] = [
                    'count'   => count($list),
                    'updated' => current_time('d.m.Y H:i'),
                    'status'  => 'ok',
                ];
            } elseif (file_exists($cache_file) && filesize($cache_file) > 0) {
                $cached_count = count(@file($cache_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []);
                $this->log[]  = '  ⚠ Используется локальный кеш источника (' . $cached_count . ' записей)';
                $source_stats[$key]['status'] = 'cached';
            } else {
                $source_stats[$key] = [
                    'count'   => 0,
                    'updated' => current_time('d.m.Y H:i'),
                    'status'  => 'error',
                ];
            }
        }

        update_option('asb_blacklist_source_stats', $source_stats);

        $merged = [];
        foreach ($enabled as $key) {
            $cache_file = $this->get_source_cache_file($key);
            if (!file_exists($cache_file)) {
                continue;
            }
            $fp = @fopen($cache_file, 'rb');
            if (!$fp) {
                continue;
            }
            while (($line = fgets($fp)) !== false) {
                $ip = trim($line);
                if ($ip !== '') {
                    $merged[$ip] = true;
                }
            }
            fclose($fp);
        }

        if (empty($merged)) {
            $err = 'Не удалось получить данные ни с одного выбранного источника (и кеш пуст).';
            $this->log[] = $err;
            return $err;
        }

        $skipped_wl = 0;
        foreach ($whitelist_ips as $wl_entry) {
            $wl_norm = strtolower(trim($wl_entry));
            if (isset($merged[$wl_norm])) {
                unset($merged[$wl_norm]);
                $skipped_wl++;
            }
        }
        if ($skipped_wl > 0) {
            $this->log[] = "Исключено по белому списку: {$skipped_wl}";
        }

        $final_entries = array_keys($merged);
        $total_count   = count($final_entries);
        $this->log[]   = "Всего уникальных записей для блокировки: {$total_count}";

        try {
            if ($mode === 'htaccess') {
                $this->unlink_wp_files();
                $deny_lines = array_map(static function ($entry) {
                    return 'Deny from ' . $entry;
                }, $final_entries);
                $this->htaccess->log = [];
                $this->htaccess->update_external_block(implode("\n", $deny_lines));
                $this->log = array_merge($this->log, $this->htaccess->log);
            } else {
                $this->clean_rules(true);
                $this->write_wp_files($final_entries);
            }

            update_option('asb_myipms_last_update', current_time('mysql'));
            update_option('asb_myipms_last_count', $total_count);
            $this->log[] = 'Обновление внешних чёрных списков успешно завершено!';
            return true;
        } catch (Exception $e) {
            $this->log[] = 'Ошибка применения правил: ' . $e->getMessage();
            return $e->getMessage();
        }
    }

    /**
     * Записывает отсортированный файл точных IP (для O(log N) поиска) и файл CIDR.
     *
     * @param string[] $entries
     * @throws Exception
     */
    private function write_wp_files(array $entries) {
        $exact_ips = [];
        $cidrs     = [];

        foreach ($entries as $entry) {
            if (strpos($entry, '/') !== false) {
                $cidrs[] = $entry;
            } else {
                $exact_ips[] = $entry;
            }
        }

        if (!ASB_IP_Helper::write_sorted_file($this->list_file, $exact_ips)) {
            throw new Exception('Не удалось записать файл ' . basename($this->list_file));
        }
        if (@file_put_contents($this->cidr_file, implode("\n", $cidrs), LOCK_EX) === false) {
            throw new Exception('Не удалось записать файл ' . basename($this->cidr_file));
        }

        $this->log[] = 'Файлы WP-блокировки обновлены: точных IP — ' . count($exact_ips) . ', CIDR-сетей — ' . count($cidrs);
    }

    private function unlink_wp_files() {
        foreach ([$this->list_file, $this->cidr_file] as $f) {
            if (file_exists($f)) {
                @unlink($f);
            }
        }
    }

    /**
     * Удаляет правила внешних списков из .htaccess (и при необходимости файлы WP-режима).
     *
     * @param bool $htaccess_only
     */
    public function clean_rules($htaccess_only = false) {
        $this->htaccess->log = [];
        $this->htaccess->remove_external_block();
        if (!empty($this->htaccess->log)) {
            $this->log = array_merge($this->log, $this->htaccess->log);
        }
        if (!$htaccess_only) {
            $this->unlink_wp_files();
        }
    }

    /**
     * Проверяет IP по локальным файлам внешних списков в режиме WP Blocking.
     * Использует O(log N) бинарный поиск без загрузки всего файла в RAM.
     *
     * @param string $ip
     * @return bool
     */
    public function is_ip_blocked($ip) {
        $ip_norm = strtolower(trim((string) $ip));
        if ($ip_norm === '') {
            return false;
        }

        if (ASB_IP_Helper::file_contains_line($this->list_file, $ip_norm)) {
            return true;
        }

        if (file_exists($this->cidr_file) && is_readable($this->cidr_file)) {
            $fp = @fopen($this->cidr_file, 'rb');
            if ($fp) {
                while (($line = fgets($fp)) !== false) {
                    $cidr = trim($line);
                    if ($cidr !== '' && ASB_IP_Helper::ip_in_cidr($ip_norm, $cidr)) {
                        fclose($fp);
                        return true;
                    }
                }
                fclose($fp);
            }
        }

        return false;
    }

    /**
     * Возвращает все IP/CIDR из текущих внешних списков (для экспорта).
     *
     * @return string[]
     */
    public function get_all_external_ips() {
        $ips = [];
        foreach ([$this->list_file, $this->cidr_file] as $file) {
            if (!file_exists($file)) {
                continue;
            }
            $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if (is_array($lines)) {
                foreach ($lines as $line) {
                    if ($line !== '#ASB_SORTED') {
                        $ips[] = $line;
                    }
                }
            }
        }

        if (empty($ips)) {
            $ips = $this->htaccess->get_external_ips_from_htaccess();
        }

        return array_values(array_unique(array_filter($ips)));
    }
}
