<?php
/**
 * ASB Attack Logger & Analytics Service.
 *
 * Ведёт компактный журнал событий (ограничен 5 000 записей, autoload = no),
 * классифицирует типы атак (метки, теги для Telegram, CSS-бейджи)
 * и строит 30-дневную статистику и сводку за последние 24 часа.
 */

defined('ABSPATH') || exit;

class ASB_Analytics {

    const ATTACK_LOG_OPTION = 'asb_attack_log';
    const MAX_LOG_ENTRIES   = 5000;

    /**
     * Записывает событие атаки в журнал.
     *
     * @param string $ip
     * @param string $type
     * @param string $target
     * @param string $user_agent
     * @param string $location
     */
    public function log_attack($ip, $type, $target = '', $user_agent = '', $location = '') {
        $log = get_option(self::ATTACK_LOG_OPTION, []);
        if (!is_array($log)) {
            $log = [];
        }

        $ua_clean = sanitize_text_field((string) $user_agent);
        if (strlen($ua_clean) > 255) {
            $ua_clean = substr($ua_clean, 0, 255);
        }

        $entry = [
            'time'   => time(),
            'ip'     => sanitize_text_field((string) $ip),
            'type'   => sanitize_text_field((string) $type),
            'target' => sanitize_text_field((string) $target),
        ];
        if ($ua_clean !== '') {
            $entry['ua'] = $ua_clean;
        }
        $loc_clean = sanitize_text_field((string) $location);
        if ($loc_clean !== '') {
            $entry['location'] = $loc_clean;
        }

        $log[] = $entry;

        if (count($log) > self::MAX_LOG_ENTRIES) {
            $log = array_slice($log, -self::MAX_LOG_ENTRIES);
        }

        update_option(self::ATTACK_LOG_OPTION, $log, 'no');
    }

    /**
     * Возвращает карту последних событий из журнала атак по IP для O(1)-обогащения таблиц.
     *
     * @return array<string, array{type:string, target:string, ua:string, location:string, time:int}>
     */
    public function get_latest_attack_meta_map() {
        $log = get_option(self::ATTACK_LOG_OPTION, []);
        $map = [];
        if (!is_array($log)) {
            return $map;
        }

        foreach ($log as $entry) {
            if (!is_array($entry) || empty($entry['ip'])) {
                continue;
            }
            $ip = (string) $entry['ip'];
            $map[$ip] = [
                'type'     => (string) ($entry['type'] ?? ''),
                'target'   => (string) ($entry['target'] ?? ''),
                'ua'       => (string) ($entry['ua'] ?? ''),
                'location' => (string) ($entry['location'] ?? ''),
                'time'     => (int) ($entry['time'] ?? 0),
            ];
        }

        return $map;
    }

    /**
     * Собирает аналитику за последние 30 дней.
     *
     * @param int $blocked_ips_count Текущее число локальных блокировок.
     * @return array
     */
    public function get_analytics_data($blocked_ips_count) {
        $log = get_option(self::ATTACK_LOG_OPTION, []);
        if (!is_array($log)) {
            $log = [];
        }

        $last_30_days = [];
        $today_ts     = (int) strtotime('today', (int) current_time('timestamp'));
        for ($i = 29; $i >= 0; $i--) {
            $last_30_days[gmdate('Y-m-d', $today_ts - ($i * DAY_IN_SECONDS))] = 0;
        }

        $attacks_by_type  = [];
        $unique_attackers = [];

        foreach ($log as $entry) {
            if (!is_array($entry) || !isset($entry['time'], $entry['type'], $entry['ip'])) {
                continue;
            }
            $type = (string) $entry['type'];
            $day  = wp_date('Y-m-d', (int) $entry['time']);
            $ip   = (string) $entry['ip'];

            $attacks_by_type[$type] = ($attacks_by_type[$type] ?? 0) + 1;
            if (isset($last_30_days[$day])) {
                $last_30_days[$day]++;
            }
            $unique_attackers[$ip] = true;
        }

        return [
            'total_attacks'          => count($log),
            'attacks_by_type'        => $attacks_by_type,
            'attacks_by_day'         => $last_30_days,
            'blocked_ips_count'      => (int) $blocked_ips_count,
            'unique_attackers'       => $unique_attackers,
            'unique_attackers_count' => count($unique_attackers),
        ];
    }

    /**
     * Возвращает сводку событий из журнала атак за последние 24 часа.
     *
     * @return array{total:int, by_type:array<string,int>, unique_ips:int}
     */
    public function get_last_24h_summary() {
        $log        = get_option(self::ATTACK_LOG_OPTION, []);
        $cutoff     = time() - DAY_IN_SECONDS;
        $total      = 0;
        $by_type    = [];
        $attack_ips = [];

        if (is_array($log)) {
            foreach ($log as $entry) {
                if (!is_array($entry) || empty($entry['time']) || (int) $entry['time'] < $cutoff) {
                    continue;
                }
                $total++;
                $type           = $entry['type'] ?? 'other';
                $by_type[$type] = ($by_type[$type] ?? 0) + 1;
                if (!empty($entry['ip'])) {
                    $attack_ips[$entry['ip']] = true;
                }
            }
        }

        return [
            'total'      => $total,
            'by_type'    => $by_type,
            'unique_ips' => count($attack_ips),
        ];
    }

    /**
     * Возвращает полную мета-информацию о типе атаки:
     * человекочитаемое название, хештег-метку для Telegram и класс бейджа для админки.
     *
     * @param string $type
     * @return array{type:string, label:string, tag:string, badge:string}
     */
    public function get_attack_type_meta($type) {
        $raw  = trim((string) $type);
        $norm = strtolower($raw);

        // Нормализация WAF-идентификаторов (waf_waf-sqli-01, WAF-XSS-01, waf_custom и т.д.)
        if (strpos($norm, 'waf') !== false) {
            if (strpos($norm, 'sqli') !== false) {
                return ['type' => 'waf_sqli', 'label' => 'WAF: SQL-инъекция', 'tag' => '#waf #sqli', 'badge' => 'asb-badge-danger'];
            }
            if (strpos($norm, 'xss') !== false) {
                return ['type' => 'waf_xss', 'label' => 'WAF: XSS-атака', 'tag' => '#waf #xss', 'badge' => 'asb-badge-danger'];
            }
            if (strpos($norm, 'lfi') !== false) {
                return ['type' => 'waf_lfi', 'label' => 'WAF: Обход каталогов / LFI', 'tag' => '#waf #lfi', 'badge' => 'asb-badge-danger'];
            }
            if (strpos($norm, 'rce') !== false) {
                return ['type' => 'waf_rce', 'label' => 'WAF: Выполнение кода (RCE)', 'tag' => '#waf #rce', 'badge' => 'asb-badge-danger'];
            }
            if (strpos($norm, 'qry') !== false || strpos($norm, 'query') !== false) {
                return ['type' => 'waf_query', 'label' => 'WAF: Опасные параметры / CRLF', 'tag' => '#waf #query', 'badge' => 'asb-badge-warning'];
            }
            if (strpos($norm, 'proto') !== false) {
                return ['type' => 'waf_proto', 'label' => 'WAF: Аномалия HTTP', 'tag' => '#waf #proto', 'badge' => 'asb-badge-warning'];
            }
            if (strpos($norm, 'custom') !== false) {
                return ['type' => 'waf_custom', 'label' => 'WAF: Своё правило', 'tag' => '#waf #custom', 'badge' => 'asb-badge-danger'];
            }
            return ['type' => 'waf', 'label' => 'WAF-атака', 'tag' => '#waf', 'badge' => 'asb-badge-danger'];
        }

        $catalog = [
            'brute_force'        => ['label' => 'Брутфорс входа',          'tag' => '#bruteforce', 'badge' => 'asb-badge-danger'],
            'login_fail'         => ['label' => 'Неудачный вход',          'tag' => '#login_fail', 'badge' => 'asb-badge-warning'],
            'geo_block'          => ['label' => 'Гео-блокировка',          'tag' => '#geoblock',   'badge' => 'asb-badge-info'],
            'file_access'        => ['label' => 'Доступ к опасным файлам', 'tag' => '#file_access','badge' => 'asb-badge-danger'],
            'myipms_blacklist'   => ['label' => 'Внешний чёрный список',   'tag' => '#blacklist',  'badge' => 'asb-badge-purple'],
            'external_blacklist' => ['label' => 'Внешний чёрный список',   'tag' => '#blacklist',  'badge' => 'asb-badge-purple'],
            'bad_reputation'     => ['label' => 'Плохая репутация IP',     'tag' => '#reputation', 'badge' => 'asb-badge-warning'],
            'user_enumeration'   => ['label' => 'Перебор пользователей',   'tag' => '#user_enum',  'badge' => 'asb-badge-warning'],
            'email_block'        => ['label' => 'Блокировка E-mail',       'tag' => '#email_spam', 'badge' => 'asb-badge-warning'],
            'manual'             => ['label' => 'Ручная блокировка',       'tag' => '#manual',     'badge' => 'asb-badge-muted'],
            'htaccess'           => ['label' => 'Правило .htaccess',       'tag' => '#htaccess',   'badge' => 'asb-badge-purple'],
            'rest_api'           => ['label' => 'Блокировка (REST API)',   'tag' => '#rest_api',   'badge' => 'asb-badge-info'],
            'cli'                => ['label' => 'Блокировка (WP-CLI)',     'tag' => '#wp_cli',     'badge' => 'asb-badge-info'],
            'other'              => ['label' => 'Другая атака',            'tag' => '#security',   'badge' => 'asb-badge-muted'],
        ];

        if (isset($catalog[$norm])) {
            return array_merge(['type' => $norm], $catalog[$norm]);
        }

        $fallback_label = $raw !== '' ? ucfirst(str_replace('_', ' ', $raw)) : 'Блокировка IP';
        return [
            'type'  => $norm !== '' ? $norm : 'other',
            'label' => $fallback_label,
            'tag'   => '#security',
            'badge' => 'asb-badge-muted',
        ];
    }

    /**
     * Человекочитаемое название типа атаки.
     *
     * @param string $type
     * @return string
     */
    public function get_attack_type_label($type) {
        $meta = $this->get_attack_type_meta($type);
        return $meta['label'];
    }
}
