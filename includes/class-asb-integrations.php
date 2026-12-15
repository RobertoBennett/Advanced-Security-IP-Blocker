<?php
/**
 * ASB External Integrations Service.
 *
 * GeoIP (ipinfo.io), ASN lookup (RIPE / HackerTarget) с локальным + in-memory кешем,
 * IPQualityScore reputation, Cloudflare Firewall API, Email и Telegram уведомления.
 */

defined('ABSPATH') || exit;

class ASB_Integrations {

    const CF_EMAIL_KEY = 'asb_cloudflare_email';
    const CF_API_KEY   = 'asb_cloudflare_api_key';
    const CF_ZONE_ID   = 'asb_cloudflare_zone_id';

    /** @var ASB_Htaccess_Manager */
    private $htaccess;

    /** @var ASB_Database */
    private $db;

    /** @var ASB_Analytics */
    private $analytics;

    /** @var array<string, string[]> Мемоизация ASN-диапазонов в рамках запроса */
    private $asn_memory_cache = [];

    /** @var array<string, array|false> Мемоизация GeoIP-данных в рамках запроса */
    private $geo_memory_cache = [];

    /** @var string[] */
    public $log = [];

    public function __construct(ASB_Htaccess_Manager $htaccess, ASB_Database $db, ASB_Analytics $analytics) {
        $this->htaccess  = $htaccess;
        $this->db        = $db;
        $this->analytics = $analytics;
    }

    /* ==========================================================
       GeoIP (ipinfo.io) с кешированием страны, города и флага
    ========================================================== */

    /**
     * Преобразует двухбуквенный ISO-код страны (RU, DE, US) в эмодзи-флаг.
     *
     * @param string $country_code
     * @return string
     */
    public static function get_country_flag($country_code) {
        $cc = strtoupper(trim((string) $country_code));
        if (!preg_match('/^[A-Z]{2}$/', $cc)) {
            return '';
        }
        $first  = 127397 + ord($cc[0]);
        $second = 127397 + ord($cc[1]);
        return html_entity_decode('&#' . $first . ';&#' . $second . ';', ENT_QUOTES, 'UTF-8');
    }

    /**
     * Формирует компактную метку местоположения из массива GeoIP.
     *
     * @param array<string, mixed>|null $geo
     * @return string
     */
    public static function format_geo_label($geo) {
        if (!is_array($geo)) {
            return '';
        }
        if (!empty($geo['label']) && is_string($geo['label'])) {
            return $geo['label'];
        }
        $country = strtoupper(trim((string) ($geo['country'] ?? '')));
        $city    = trim((string) ($geo['city'] ?? ''));
        $region  = trim((string) ($geo['region'] ?? ''));

        if ($country === '') {
            return '';
        }

        $flag  = self::get_country_flag($country);
        $parts = [$country];
        if ($city !== '') {
            $parts[] = $city;
        } elseif ($region !== '') {
            $parts[] = $region;
        }

        return trim(($flag !== '' ? ($flag . ' ') : '') . implode(', ', $parts));
    }

    /**
     * Возвращает полную GeoIP-информацию по IP с 7-дневным файловым и in-memory кешем.
     * При $allow_network = false читает только кеш (для мгновенного рендера таблиц админки).
     *
     * @param string $ip
     * @param bool   $allow_network
     * @return array{country:string, region:string, city:string, org:string, label:string}|null
     */
    public function get_ip_location_info($ip, $allow_network = true) {
        $ip = trim((string) $ip);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return null;
        }

        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return [
                'country' => '',
                'region'  => '',
                'city'    => '',
                'org'     => '',
                'label'   => 'Локальная сеть',
            ];
        }

        if (array_key_exists($ip, $this->geo_memory_cache)) {
            $cached = $this->geo_memory_cache[$ip];
            if ($cached !== false || !$allow_network) {
                return $cached ?: null;
            }
        }

        $cache_file = $this->htaccess->get_cache_dir() . 'geo_ipinfo_' . md5($ip) . '.json';
        if (file_exists($cache_file)) {
            $data = json_decode((string) @file_get_contents($cache_file), true);
            if (is_array($data) && isset($data['timestamp']) && (time() - (int) $data['timestamp']) < WEEK_IN_SECONDS) {
                $country = (string) ($data['country'] ?? '');
                if ($country !== '') {
                    $info = [
                        'country' => $country,
                        'region'  => (string) ($data['region'] ?? ''),
                        'city'    => (string) ($data['city'] ?? ''),
                        'org'     => (string) ($data['org'] ?? ''),
                        'label'   => '',
                    ];
                    $info['label'] = self::format_geo_label($info);
                    $this->geo_memory_cache[$ip] = $info;
                    return $info;
                }
            }
        }

        if (!$allow_network) {
            $this->geo_memory_cache[$ip] = false;
            return null;
        }

        $api_key = (string) apply_filters('asb_ipinfo_token', 'd3992412cdd465');
        $json    = ASB_Http_Client::get_json("https://ipinfo.io/{$ip}?token={$api_key}", ['timeout' => 3]);
        if (is_array($json) && !empty($json['country'])) {
            $info = [
                'country' => sanitize_text_field((string) $json['country']),
                'region'  => sanitize_text_field((string) ($json['region'] ?? '')),
                'city'    => sanitize_text_field((string) ($json['city'] ?? '')),
                'org'     => sanitize_text_field((string) ($json['org'] ?? '')),
                'label'   => '',
            ];
            $info['label'] = self::format_geo_label($info);

            $this->htaccess->ensure_directories();
            @file_put_contents(
                $cache_file,
                wp_json_encode([
                    'timestamp' => time(),
                    'country'   => $info['country'],
                    'region'    => $info['region'],
                    'city'      => $info['city'],
                    'org'       => $info['org'],
                ]),
                LOCK_EX
            );

            $this->geo_memory_cache[$ip] = $info;
            return $info;
        }

        $this->geo_memory_cache[$ip] = false;
        return null;
    }

    /**
     * Возвращает отформатированное местоположение для IP (флаг, страна, город) или пустую строку.
     *
     * @param string $ip
     * @param bool   $allow_network
     * @return string
     */
    public function format_location_for_ip($ip, $allow_network = false) {
        $info = $this->get_ip_location_info($ip, $allow_network);
        return is_array($info) ? (string) ($info['label'] ?? '') : '';
    }

    public function get_ip_country($ip) {
        $info = $this->get_ip_location_info($ip, true);
        return (is_array($info) && !empty($info['country'])) ? $info['country'] : null;
    }

    /* ==========================================================
       ASN Prefix Resolution & Caching
    ========================================================== */

    private function get_asn_cache_file($asn) {
        return $this->htaccess->get_cache_dir() . 'asn_' . $asn . '.json';
    }

    public function clear_asn_cache() {
        $this->asn_memory_cache = [];
        $files = glob($this->htaccess->get_cache_dir() . 'asn_*.json');
        if (is_array($files)) {
            foreach ($files as $f) {
                @unlink($f);
            }
        }
        $this->log[] = 'Кеш ASN очищен';
    }

    public function get_asn_ip_ranges($asn) {
        $asn = str_ireplace('AS', '', trim((string) $asn));
        if (!ctype_digit($asn)) {
            return false;
        }

        if (isset($this->asn_memory_cache[$asn])) {
            return $this->asn_memory_cache[$asn];
        }

        $cache_file = $this->get_asn_cache_file($asn);
        if (file_exists($cache_file)) {
            $data = json_decode((string) @file_get_contents($cache_file), true);
            if (is_array($data) && isset($data['timestamp'], $data['ranges']) && (time() - (int) $data['timestamp']) < DAY_IN_SECONDS) {
                $this->asn_memory_cache[$asn] = $data['ranges'];
                $this->log[]                  = "ASN AS{$asn}: использованы кешированные диапазоны";
                return $data['ranges'];
            }
        }

        $ranges  = [];
        $sources = [
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{$asn}",
            "https://api.hackertarget.com/aslookup/?q=AS{$asn}",
        ];

        foreach ($sources as $url) {
            $resp = ASB_Http_Client::get($url, ['timeout' => 10]);
            if ($resp === false) {
                continue;
            }

            if (strpos($url, 'ripe.net') !== false) {
                $json = json_decode($resp, true);
                if (!empty($json['data']['prefixes'])) {
                    foreach ($json['data']['prefixes'] as $p) {
                        if (!empty($p['prefix'])) {
                            $ranges[] = $p['prefix'];
                        }
                    }
                }
            } else {
                foreach (ASB_IP_Helper::parse_lines($resp) as $line) {
                    if (preg_match('/(\d+\.\d+\.\d+\.\d+\/\d+)/', $line, $m)) {
                        $ranges[] = $m[1];
                    }
                }
            }

            if (!empty($ranges)) {
                break;
            }
        }

        $unique = array_values(array_unique($ranges));
        if (!empty($unique)) {
            $this->htaccess->ensure_directories();
            @file_put_contents(
                $cache_file,
                wp_json_encode(['timestamp' => time(), 'asn' => $asn, 'ranges' => $unique]),
                LOCK_EX
            );
            $this->log[] = "ASN AS{$asn}: кешировано " . count($unique) . ' диапазонов';
        }

        $this->asn_memory_cache[$asn] = $unique;
        return $unique;
    }

    /* ==========================================================
       External IP Reputation
    ========================================================== */

    public function check_external_reputation($ip) {
        $url = 'https://ipqualityscore.com/api/json/ip/reputation?ip=' . rawurlencode($ip) . '&strictness=1&allow_public_access=true';
        return ASB_Http_Client::get_json($url, ['timeout' => 5]);
    }

    /* ==========================================================
       Cloudflare Firewall API
    ========================================================== */

    public function is_cloudflare_configured() {
        return (bool) (get_option(self::CF_EMAIL_KEY) && get_option(self::CF_API_KEY) && get_option(self::CF_ZONE_ID));
    }

    private function get_cf_headers() {
        return [
            'X-Auth-Email' => get_option(self::CF_EMAIL_KEY),
            'X-Auth-Key'   => get_option(self::CF_API_KEY),
            'Content-Type' => 'application/json',
        ];
    }

    private function detect_cf_target_type($target) {
        if (stripos($target, 'AS') === 0) {
            return 'asn';
        }
        return strpos($target, '/') !== false ? 'ip_range' : 'ip';
    }

    public function block_ip_cloudflare($target, $reason) {
        if (!$this->is_cloudflare_configured()) {
            return false;
        }
        $zone_id = get_option(self::CF_ZONE_ID);
        $url     = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/firewall/access_rules/rules";

        $response = wp_remote_post($url, [
            'headers'     => $this->get_cf_headers(),
            'body'        => wp_json_encode([
                'mode'          => 'block',
                'configuration' => [
                    'target' => $this->detect_cf_target_type($target),
                    'value'  => $target,
                ],
                'notes'         => "ASB: {$reason} - {$target}",
            ]),
            'data_format' => 'body',
            'timeout'     => 20,
        ]);

        if (is_wp_error($response)) {
            $this->log[] = 'Cloudflare Block Error: ' . $response->get_error_message();
            return false;
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        $body = json_decode(wp_remote_retrieve_body($response), true);
        if ($code !== 200 || ($body['success'] ?? false) !== true) {
            $msg = $body['errors'][0]['message'] ?? 'Неизвестная ошибка Cloudflare API';
            $this->log[] = "Cloudflare Block Failed ({$code}): {$msg}";
            return false;
        }
        return true;
    }

    public function unblock_ip_cloudflare($target) {
        if (!$this->is_cloudflare_configured()) {
            return false;
        }
        $zone_id     = get_option(self::CF_ZONE_ID);
        $target_type = $this->detect_cf_target_type($target);
        $search_url  = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/firewall/access_rules/rules"
            . '?mode=block&configuration.target=' . rawurlencode($target_type)
            . '&configuration.value=' . rawurlencode($target)
            . '&per_page=1';

        $resp_search = wp_remote_get($search_url, ['headers' => $this->get_cf_headers(), 'timeout' => 20]);
        if (is_wp_error($resp_search) || (int) wp_remote_retrieve_response_code($resp_search) !== 200) {
            return false;
        }

        $search_body = json_decode(wp_remote_retrieve_body($resp_search), true);
        $rule        = $search_body['result'][0] ?? null;
        if (!$rule || empty($rule['id'])) {
            return true;
        }

        $del_url = "https://api.cloudflare.com/client/v4/zones/{$zone_id}/firewall/access_rules/rules/{$rule['id']}";
        $resp    = wp_remote_request($del_url, [
            'method'  => 'DELETE',
            'headers' => $this->get_cf_headers(),
            'timeout' => 20,
        ]);
        return !is_wp_error($resp) && (int) wp_remote_retrieve_response_code($resp) === 200;
    }

    /* ==========================================================
       Email & Telegram Notifications + Daily Report
    ========================================================== */

    public function send_block_notification($ip, $username, $attempts, $method = 'htaccess + WordPress') {
        $admin   = get_option('admin_email');
        $site    = get_bloginfo('name');
        $url     = get_site_url();
        $time    = current_time('mysql');
        $subject = "[{$site}] IP {$ip} заблокирован";
        $msg     = "Внимание! На сайте {$site} обнаружена попытка брутфорса.\n\n"
            . "IP: {$ip}\n"
            . "Пользователь: {$username}\n"
            . "Попыток: {$attempts}\n"
            . "Метод: {$method}\n"
            . "Время: {$time}\n\n"
            . "Панель: {$url}/wp-admin/options-general.php?page=advanced-security-blocker";
        wp_mail($admin, $subject, $msg);
    }

    public function send_telegram_message($text, $override_token = null, $override_chat_id = null) {
        $token = $override_token !== null ? trim((string) $override_token) : trim((string) get_option('asb_telegram_token', ''));
        $chat  = $override_chat_id !== null ? trim((string) $override_chat_id) : trim((string) get_option('asb_telegram_chat_id', ''));

        if ($token === '' || $chat === '') {
            return ['ok' => false, 'error' => 'Не заполнены Bot Token или Chat ID'];
        }

        $url  = "https://api.telegram.org/bot{$token}/sendMessage";
        $resp = wp_remote_post($url, [
            'body'    => [
                'chat_id'                  => $chat,
                'text'                     => $text,
                'parse_mode'               => 'HTML',
                'disable_web_page_preview' => true,
            ],
            'timeout' => 10,
        ]);

        if (is_wp_error($resp)) {
            return ['ok' => false, 'error' => $resp->get_error_message()];
        }

        $body = json_decode(wp_remote_retrieve_body($resp), true);
        if (isset($body['ok']) && $body['ok'] === true) {
            return ['ok' => true, 'error' => ''];
        }

        $desc = isset($body['description']) ? $body['description'] : ('HTTP ' . wp_remote_retrieve_response_code($resp));
        return ['ok' => false, 'error' => $desc];
    }

    /**
     * Формирует структурированное Telegram-уведомление с меткой типа атаки,
     * местоположением (GeoIP) и User-Agent.
     *
     * @param array<string, mixed> $payload
     * @return string
     */
    public function build_block_telegram_message(array $payload) {
        $site        = esc_html(get_bloginfo('name'));
        $ip          = (string) ($payload['ip'] ?? '');
        $attack_type = (string) ($payload['attack_type'] ?? 'other');
        $meta        = $this->analytics->get_attack_type_meta($attack_type);
        $location    = trim((string) ($payload['location'] ?? ''));
        $user_agent  = trim((string) ($payload['user_agent'] ?? ''));
        $details     = trim((string) ($payload['details'] ?? ''));
        $block_mode  = trim((string) ($payload['block_mode'] ?? ''));
        $time_str    = wp_date('d.m.Y H:i:s');

        if ($location === '' && $ip !== '') {
            $location = $this->format_location_for_ip($ip, true);
        }
        if ($location === '') {
            $location = 'Не определено';
        }

        if ($user_agent === '') {
            $user_agent = '—';
        } elseif (strlen($user_agent) > 180) {
            $user_agent = substr($user_agent, 0, 177) . '...';
        }

        $lines   = [];
        $lines[] = "🔒 <b>[{$site}] Блокировка IP</b>";
        $lines[] = '🏷 <b>Тип атаки:</b> ' . esc_html($meta['label']) . ' <code>' . esc_html($meta['tag']) . '</code>';
        $lines[] = '🌐 <b>IP:</b> <code>' . esc_html($ip) . '</code>' . ($block_mode !== '' ? (' (' . esc_html($block_mode) . ')') : '');
        $lines[] = '📍 <b>Местоположение:</b> ' . esc_html($location);
        $lines[] = '🖥 <b>User-Agent:</b> <code>' . esc_html($user_agent) . '</code>';
        if ($details !== '') {
            $lines[] = '📌 <b>Детали:</b> ' . esc_html($details);
        }
        $lines[] = '🕒 <b>Время:</b> ' . esc_html($time_str);

        return implode("\n", $lines);
    }

    /**
     * Отправляет мгновенное Telegram-уведомление об атаке/блокировке с опциональной
     * дедупликацией (чтобы бот-атака не создавала шторм сообщений).
     *
     * @param array<string, mixed> $payload
     * @param int                  $dedup_seconds
     * @return array{ok:bool, error:string}
     */
    public function send_attack_telegram_alert(array $payload, $dedup_seconds = 0) {
        if (get_option('asb_telegram_instant_alerts', '1') !== '1') {
            return ['ok' => false, 'error' => 'Мгновенные уведомления отключены'];
        }
        if (!get_option('asb_telegram_token') || !get_option('asb_telegram_chat_id')) {
            return ['ok' => false, 'error' => 'Telegram не настроен'];
        }

        $dedup_seconds = (int) $dedup_seconds;
        if ($dedup_seconds > 0) {
            $key = 'asb_tg_al_' . md5((string) ($payload['ip'] ?? '') . '|' . (string) ($payload['attack_type'] ?? ''));
            if (get_transient($key)) {
                return ['ok' => false, 'error' => 'Пропущено (дедупликация)'];
            }
            set_transient($key, 1, $dedup_seconds);
        }

        $text = $this->build_block_telegram_message($payload);
        return $this->send_telegram_message($text);
    }

    public function schedule_daily_telegram_report() {
        wp_clear_scheduled_hook('asb_daily_telegram_report_event');
        if (get_option('asb_telegram_daily_report', '0') !== '1') {
            return;
        }

        $time_str = (string) get_option('asb_telegram_report_time', '09:00');
        if (!preg_match('/^([01]\d|2[0-3]):([0-5]\d)$/', $time_str, $m)) {
            $m = [0, '09', '00'];
        }

        try {
            $tz     = wp_timezone();
            $now    = new DateTimeImmutable('now', $tz);
            $target = $now->setTime((int) $m[1], (int) $m[2], 0);
            if ($target->getTimestamp() <= $now->getTimestamp() + 30) {
                $target = $target->modify('+1 day');
            }
            $ts = $target->getTimestamp();
        } catch (Exception $e) {
            $ts = time() + 3600;
        }

        wp_schedule_event($ts, 'daily', 'asb_daily_telegram_report_event');
    }

    public function build_daily_telegram_report($local_total) {
        $site     = esc_html(get_bloginfo('name'));
        $site_url = esc_html(home_url());
        $date_str = wp_date('d.m.Y H:i');

        $login_stats    = $this->db->get_login_attempts_stats();
        $log_24h        = $this->analytics->get_last_24h_summary();
        $external_total = (int) get_option('asb_myipms_last_count', 0);
        $ext_updated    = (string) get_option('asb_myipms_last_update', 'Никогда');

        $lines   = [];
        $lines[] = '📊 <b>Ежедневный отчёт безопасности</b>';
        $lines[] = "🌐 Сайт: <b>{$site}</b> ({$site_url})";
        $lines[] = "🕒 Дата: {$date_str}";
        $lines[] = '';
        $lines[] = '<b>Сводка за последние 24 часа:</b>';
        $lines[] = "• Неудачных попыток входа: <b>{$login_stats['total_attempts']}</b> (уникальных IP: {$login_stats['unique_ips']})";
        $lines[] = "• Заблокировано за брутфорс: <b>{$login_stats['blocked_ips']}</b>";
        $lines[] = "• Зафиксировано атак в журнале: <b>{$log_24h['total']}</b> (уникальных IP: {$log_24h['unique_ips']})";

        if (!empty($log_24h['by_type'])) {
            $lines[] = '';
            $lines[] = '<b>Распределение атак по типам:</b>';
            $by_type = $log_24h['by_type'];
            arsort($by_type);
            foreach ($by_type as $type => $cnt) {
                $label   = esc_html($this->analytics->get_attack_type_label($type));
                $lines[] = "  ◦ {$label}: <b>{$cnt}</b>";
            }
        }

        if (!empty($login_stats['top_ips'])) {
            $lines[] = '';
            $lines[] = '<b>Топ-5 активных IP за 24ч:</b>';
            foreach (array_slice($login_stats['top_ips'], 0, 5) as $row) {
                $flag    = $row->is_blocked ? '🔒' : '⚠️';
                $ip_esc  = esc_html($row->ip_address);
                $loc     = $this->format_location_for_ip($row->ip_address, false);
                $loc_str = $loc !== '' ? (' · ' . esc_html($loc)) : '';
                $lines[] = "  {$flag} <code>{$ip_esc}</code>{$loc_str} — {$row->attempts} попыток";
            }
        }

        $lines[] = '';
        $lines[] = '<b>Текущее состояние базы блокировок:</b>';
        $lines[] = "• Локальная база (WP + .htaccess): <b>" . (int) $local_total . '</b>';
        $lines[] = "• Внешние чёрные списки: <b>{$external_total}</b> (обновл.: {$ext_updated})";

        return implode("\n", $lines);
    }
}
