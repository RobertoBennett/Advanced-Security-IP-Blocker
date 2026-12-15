<?php
/**
 * ASB Admin AJAX Handler.
 *
 * Централизует все 18 AJAX-обработчиков админ-панели с единой проверкой прав
 * доступа и nonce (`verify_request()`).
 */

defined('ABSPATH') || exit;

class ASB_Ajax_Handler {

    /** @var Advanced_Security_Blocker */
    private $plugin;

    public function __construct(Advanced_Security_Blocker $plugin) {
        $this->plugin = $plugin;
    }

    /**
     * Регистрирует все AJAX-хуки ядра.
     */
    public function register_hooks() {
        $actions = [
            'asb_save_settings'          => 'save_settings',
            'asb_get_login_stats'        => 'get_login_stats',
            'asb_get_recent_attempts'    => 'get_recent_attempts',
            'asb_cleanup_old_attempts'   => 'cleanup_old_attempts',
            'asb_get_block_history'      => 'get_block_history',
            'asb_get_blocked_ips_table'  => 'get_blocked_ips_table',
            'asb_batch_block_ip'         => 'batch_block_ip',
            'asb_batch_unblock_ip'       => 'batch_unblock_ip',
            'asb_quick_add_whitelist'    => 'quick_add_whitelist',
            'asb_export_blocked_ips'     => 'export_blocked_ips',
            'asb_get_whitelist_table'    => 'get_whitelist_table',
            'asb_batch_remove_whitelist' => 'batch_remove_whitelist',
            'asb_run_myipms_update'      => 'run_myipms_update',
            'asb_clear_external_lists'   => 'clear_external_lists',
            'asb_telegram_test'          => 'telegram_test',
            'asb_telegram_send_daily_now'=> 'telegram_send_daily_now',
            'asb_status_quick_action'    => 'status_quick_action',
            'asb_get_analytics_data'     => 'get_analytics_data',
        ];

        foreach ($actions as $hook => $method) {
            add_action('wp_ajax_' . $hook, [$this, $method]);
        }
    }

    /**
     * Единая проверка прав администратора и CSRF nonce.
     *
     * @param bool $die_on_fail Для file-download endpoints использовать wp_die.
     */
    private function verify_request($die_on_fail = false) {
        if (!current_user_can('manage_options')) {
            if ($die_on_fail) {
                wp_die('Недостаточно прав', 'Forbidden', ['response' => 403]);
            }
            wp_send_json_error(['message' => 'Недостаточно прав']);
        }
        check_ajax_referer('asb_ajax_nonce', 'nonce');
    }

    public function save_settings() {
        $this->verify_request();

        $section           = sanitize_key($_POST['section'] ?? '');
        $this->plugin->log = [];
        $extra             = [];
        $htaccess          = $this->plugin->htaccess();
        $integrations      = $this->plugin->integrations();
        $external          = $this->plugin->external_lists();
        $asn_resolver      = [$integrations, 'get_asn_ip_ranges'];

        switch ($section) {
            case 'ip_blocker':
                $ips = sanitize_textarea_field(wp_unslash($_POST['ip_addresses'] ?? ''));
                $res = $htaccess->update_ip_rules($ips, $asn_resolver);
                $this->plugin->log = $htaccess->log;
                if ($res !== true) {
                    wp_send_json_error(['message' => 'Ошибка IP-правил: ' . $res, 'log' => $this->plugin->log]);
                }
                $msg = 'IP-правила успешно обновлены (дубли удалены)';
                break;

            case 'login_protection':
                $whitelist   = sanitize_textarea_field(wp_unslash($_POST['login_whitelist_ips'] ?? ''));
                $protect_wp  = !empty($_POST['protect_wp_login']);
                $protect_xml = !empty($_POST['protect_xmlrpc']);
                $res         = $htaccess->update_login_protection($whitelist, $protect_wp, $protect_xml, $asn_resolver);
                $this->plugin->log = $htaccess->log;
                if ($res !== true) {
                    wp_send_json_error(['message' => 'Ошибка защиты входа: ' . $res, 'log' => $this->plugin->log]);
                }
                $msg = 'Защита wp-login.php / xmlrpc.php сохранена';
                break;

            case 'file_protection':
                $files = sanitize_textarea_field(wp_unslash($_POST['dangerous_files'] ?? ''));
                update_option('asb_dangerous_files', $files);
                $res = $htaccess->update_file_protection($files);
                $this->plugin->log = $htaccess->log;
                if ($res !== true) {
                    wp_send_json_error(['message' => 'Ошибка защиты файлов: ' . $res, 'log' => $this->plugin->log]);
                }
                $msg = 'Защита файлов обновлена';
                break;

            case 'bot_protection':
                $bots = sanitize_textarea_field(wp_unslash($_POST['blocked_bots'] ?? ''));
                update_option('asb_blocked_bots', $bots);
                $res = $htaccess->update_bot_protection($bots);
                $this->plugin->log = $htaccess->log;
                if ($res !== true) {
                    wp_send_json_error(['message' => 'Ошибка защиты от ботов: ' . $res, 'log' => $this->plugin->log]);
                }
                $msg = 'Настройки блокировки ботов сохранены';
                break;

            case 'brute_force':
                update_option('asb_site_wide_blocking',   !empty($_POST['site_wide_blocking']) ? '1' : '0');
                update_option('asb_brute_force_enabled',  !empty($_POST['brute_force_enabled']) ? '1' : '0');
                update_option('asb_max_attempts',         max(1, intval($_POST['max_attempts'] ?? 5)));
                update_option('asb_time_window',          max(1, intval($_POST['time_window'] ?? 15)));
                update_option('asb_block_duration',       max(0, intval($_POST['block_duration'] ?? 60)));
                update_option('asb_auto_add_to_htaccess', !empty($_POST['auto_add_to_htaccess']) ? '1' : '0');
                update_option('asb_email_notifications',  !empty($_POST['email_notifications']) ? '1' : '0');
                update_option('asb_fail2ban_enabled',     !empty($_POST['fail2ban_enabled']) ? '1' : '0');
                update_option('asb_external_blacklist',   !empty($_POST['external_blacklist']) ? '1' : '0');
                update_option('asb_geo_block_countries',  sanitize_text_field(wp_unslash($_POST['geo_block_countries'] ?? '')));
                update_option('asb_rate_limit_enabled',   !empty($_POST['rate_limit_enabled']) ? '1' : '0');
                $msg = 'Настройки брутфорс-защиты сохранены';
                break;

            case 'myipms':
                $enabled  = !empty($_POST['myipms_enabled']) ? '1' : '0';
                $mode     = ($_POST['myipms_mode'] ?? 'htaccess') === 'wp' ? 'wp' : 'htaccess';
                $schedule = sanitize_key($_POST['myipms_schedule'] ?? 'hourly');
                if (!in_array($schedule, ['hourly', 'twicedaily', 'daily'], true)) {
                    $schedule = 'hourly';
                }

                $catalog  = $external->get_catalog();
                $raw_srcs = isset($_POST['blacklist_sources']) && is_array($_POST['blacklist_sources']) ? $_POST['blacklist_sources'] : [];
                $sources  = array_values(array_intersect(array_map('sanitize_key', $raw_srcs), array_keys($catalog)));

                update_option('asb_myipms_enabled',    $enabled);
                update_option('asb_myipms_mode',       $mode);
                update_option('asb_myipms_schedule',   $schedule);
                update_option('asb_blacklist_sources', $sources);

                $external->schedule_cron();

                if ($enabled === '0') {
                    $external->clean_rules(false);
                    update_option('asb_myipms_last_count', 0);
                    $msg = 'Внешние списки отключены, правила удалены';
                } else {
                    $msg = 'Настройки внешних списков и расписание CRON сохранены (выбрано источников: ' . count($sources) . ')';
                }

                $extra['last_update']  = get_option('asb_myipms_last_update', 'Никогда');
                $extra['next_cron']    = $this->plugin->get_formatted_next_cron(ASB_External_Lists::CRON_HOOK);
                $extra['source_stats'] = get_option('asb_blacklist_source_stats', []);
                break;

            case 'cache':
                update_option('asb_clear_cache_enabled',    !empty($_POST['clear_cache_enabled']) ? '1' : '0');
                update_option('asb_redis_shared_blocklist', !empty($_POST['redis_shared']) ? '1' : '0');
                $msg = 'Настройки кеша сохранены';
                break;

            case 'telegram':
                $token   = sanitize_text_field(wp_unslash($_POST['telegram_token'] ?? ''));
                $chat_id = sanitize_text_field(wp_unslash($_POST['telegram_chat_id'] ?? ''));
                $instant = !empty($_POST['telegram_instant_alerts']) ? '1' : '0';
                $daily   = !empty($_POST['telegram_daily_report']) ? '1' : '0';
                $rtime   = sanitize_text_field(wp_unslash($_POST['telegram_report_time'] ?? '09:00'));
                if (!preg_match('/^([01]\d|2[0-3]):([0-5]\d)$/', $rtime)) {
                    $rtime = '09:00';
                }

                update_option('asb_telegram_token',          $token);
                update_option('asb_telegram_chat_id',        $chat_id);
                update_option('asb_telegram_instant_alerts', $instant);
                update_option('asb_telegram_daily_report',   $daily);
                update_option('asb_telegram_report_time',    $rtime);

                $integrations->schedule_daily_telegram_report();

                $extra['tg_next_report'] = $this->plugin->get_formatted_next_cron('asb_daily_telegram_report_event');
                $msg = 'Настройки Telegram сохранены';
                break;

            case 'cloudflare':
                update_option(ASB_Integrations::CF_EMAIL_KEY, sanitize_email(wp_unslash($_POST[ASB_Integrations::CF_EMAIL_KEY] ?? '')));
                update_option(ASB_Integrations::CF_API_KEY,   sanitize_text_field(wp_unslash($_POST[ASB_Integrations::CF_API_KEY] ?? '')));
                update_option(ASB_Integrations::CF_ZONE_ID,   sanitize_text_field(wp_unslash($_POST[ASB_Integrations::CF_ZONE_ID] ?? '')));
                $extra['cf_status_html'] = $integrations->is_cloudflare_configured()
                    ? '<span class="asb-badge asb-badge-success">Настроено</span>'
                    : '<span class="asb-badge asb-badge-warning">Не настроено</span>';
                $msg = 'Настройки Cloudflare сохранены';
                break;

            default:
                wp_send_json_error(['message' => 'Неизвестная секция настроек']);
        }

        wp_send_json_success([
            'message' => $msg,
            'log'     => $this->plugin->log,
            'kpis'    => $this->plugin->get_header_kpis(),
            'extra'   => $extra,
        ]);
    }

    public function run_myipms_update() {
        $this->verify_request();

        $single_source = sanitize_key($_POST['single_source'] ?? '');
        $catalog       = $this->plugin->get_blacklist_sources_catalog();

        if (isset($_POST['sources']) && is_array($_POST['sources'])) {
            $sources = array_values(array_intersect(array_map('sanitize_key', $_POST['sources']), array_keys($catalog)));
            if ($single_source && isset($catalog[$single_source]) && !in_array($single_source, $sources, true)) {
                $sources[] = $single_source;
            }
            update_option('asb_blacklist_sources', $sources);
        } else {
            $sources = $this->plugin->get_enabled_blacklist_sources();
        }

        if (isset($_POST['mode'])) {
            $mode = $_POST['mode'] === 'wp' ? 'wp' : 'htaccess';
            update_option('asb_myipms_mode', $mode);
        }

        $result = $this->plugin->process_myipms_update($single_source ?: null, $sources, true);
        if ($result === true) {
            wp_send_json_success([
                'message'      => $single_source
                    ? ('Источник «' . ($catalog[$single_source]['name'] ?? $single_source) . '» успешно обновлён!')
                    : 'Выбранные чёрные списки успешно обновлены!',
                'log_lines'    => $this->plugin->log,
                'last_update'  => get_option('asb_myipms_last_update', 'Никогда'),
                'total_count'  => (int) get_option('asb_myipms_last_count', 0),
                'source_stats' => get_option('asb_blacklist_source_stats', []),
                'kpis'         => $this->plugin->get_header_kpis(),
            ]);
        }

        wp_send_json_error([
            'message'   => 'Ошибка обновления: ' . $result,
            'log_lines' => $this->plugin->log,
        ]);
    }

    public function clear_external_lists() {
        $this->verify_request();
        $this->plugin->external_lists()->clean_rules(false);
        update_option('asb_myipms_last_count', 0);

        wp_send_json_success([
            'message' => 'Правила внешних чёрных списков удалены',
            'kpis'    => $this->plugin->get_header_kpis(),
        ]);
    }

    public function get_blocked_ips_table() {
        $this->verify_request();

        $search   = sanitize_text_field(wp_unslash($_POST['search'] ?? ''));
        $page     = max(1, intval($_POST['page'] ?? 1));
        $per_page = intval($_POST['per_page'] ?? get_option('asb_blocked_per_page', 20));

        if (!in_array($per_page, [10, 20, 50, 100, 200, 500], true)) {
            $per_page = 20;
        }
        update_option('asb_blocked_per_page', (string) $per_page);

        wp_send_json_success([
            'table_html' => $this->plugin->render_blocked_ips_table_html($search, $page, $per_page),
            'kpis'       => $this->plugin->get_header_kpis(),
        ]);
    }

    public function batch_unblock_ip() {
        $this->verify_request();

        $ips = $_POST['ips'] ?? [];
        if (!is_array($ips) || empty($ips)) {
            wp_send_json_error('Ничего не выбрано');
        }

        $count = 0;
        foreach ($ips as $ip) {
            $ip = sanitize_text_field(wp_unslash($ip));
            if ($ip !== '') {
                $this->plugin->unblock_ip_address($ip, 'Разблокировка из админ-панели');
                $count++;
            }
        }

        wp_send_json_success([
            'message' => 'Разблокировано записей: ' . $count,
            'kpis'    => $this->plugin->get_header_kpis(),
        ]);
    }

    public function quick_add_whitelist() {
        $this->verify_request();

        $ips    = $_POST['ips'] ?? [];
        $reason = sanitize_text_field(wp_unslash($_POST['reason'] ?? 'Добавлено из панели безопасности'));
        if (!is_array($ips) || empty($ips)) {
            wp_send_json_error(['message' => 'Не переданы IP-адреса']);
        }

        $added   = 0;
        $invalid = [];
        foreach ($ips as $ip) {
            $ip = sanitize_text_field(wp_unslash($ip));
            if ($ip === '') {
                continue;
            }
            if (!ASB_IP_Helper::is_valid_entry($ip)) {
                $invalid[] = $ip;
                continue;
            }
            $this->plugin->add_to_whitelist($ip, $reason);
            if ($this->plugin->is_ip_present_in_blocklists($ip)) {
                $this->plugin->unblock_ip_address($ip, 'Перемещено в белый список');
            }
            $added++;
        }

        if ($added === 0 && !empty($invalid)) {
            wp_send_json_error(['message' => 'Некорректный формат: ' . implode(', ', $invalid)]);
        }

        $msg = 'Добавлено в белый список: ' . $added;
        if (!empty($invalid)) {
            $msg .= ' (пропущено некорректных: ' . count($invalid) . ')';
        }

        wp_send_json_success([
            'message' => $msg,
            'kpis'    => $this->plugin->get_header_kpis(),
        ]);
    }

    public function export_blocked_ips() {
        $this->verify_request(true);

        $format = sanitize_key($_GET['format'] ?? 'txt');
        $scope  = sanitize_key($_GET['scope'] ?? 'all_local');

        $rows       = [];
        $seen       = [];
        $local_data = $this->plugin->get_all_blocked_ips('', 1, 999999);

        if (in_array($scope, ['all_local', 'all_with_external', 'wp_only', 'htaccess_only'], true)) {
            foreach ($local_data['all'] as $item) {
                if ($scope === 'wp_only' && $item['type'] !== 'permanent') {
                    continue;
                }
                if ($scope === 'htaccess_only' && $item['type'] !== 'htaccess') {
                    continue;
                }
                $rows[]            = $item;
                $seen[$item['ip']] = true;
            }
        }

        if (in_array($scope, ['all_with_external', 'external_only'], true)) {
            $ext_updated = (string) get_option('asb_myipms_last_update', '—');
            foreach ($this->plugin->external_lists()->get_all_external_ips() as $ip) {
                if (!isset($seen[$ip])) {
                    $rows[] = [
                        'ip'           => $ip,
                        'type'         => 'external',
                        'last_attempt' => $ext_updated,
                    ];
                    $seen[$ip] = true;
                }
            }
        }

        $date     = wp_date('Y-m-d_His');
        $ext      = in_array($format, ['txt', 'csv', 'json', 'htaccess', 'nginx'], true) ? $format : 'txt';
        $file_ext = ($ext === 'htaccess' || $ext === 'nginx') ? 'conf' : $ext;
        $filename = "asb-blocked-ips-{$scope}-{$date}.{$file_ext}";

        nocache_headers();
        header('Content-Disposition: attachment; filename="' . $filename . '"');

        switch ($ext) {
            case 'csv':
                header('Content-Type: text/csv; charset=utf-8');
                echo "\xEF\xBB\xBF";
                $out = fopen('php://output', 'w');
                fputcsv($out, ['IP / CIDR / ASN', 'Тип блокировки', 'Тип атаки', 'Местоположение', 'User-Agent', 'Формат', 'Последняя активность'], ';');
                foreach ($rows as $r) {
                    fputcsv($out, [
                        $r['ip'],
                        $r['type'],
                        $r['attack_label'] ?? ($r['type'] === 'external' ? 'Внешний чёрный список' : ''),
                        $r['location'] ?? '',
                        $r['user_agent'] ?? '',
                        ASB_IP_Helper::get_entry_type($r['ip']),
                        $r['last_attempt'],
                    ], ';');
                }
                fclose($out);
                break;

            case 'json':
                header('Content-Type: application/json; charset=utf-8');
                echo wp_json_encode([
                    'exported_at' => current_time('mysql'),
                    'site'        => home_url(),
                    'scope'       => $scope,
                    'total'       => count($rows),
                    'items'       => $rows,
                ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
                break;

            case 'htaccess':
                header('Content-Type: text/plain; charset=utf-8');
                echo '# Advanced Security IP Blocker Export (' . current_time('mysql') . ")\n";
                echo '# Total: ' . count($rows) . "\n";
                foreach ($rows as $r) {
                    echo 'Deny from ' . $r['ip'] . "\n";
                }
                break;

            case 'nginx':
                header('Content-Type: text/plain; charset=utf-8');
                echo '# Advanced Security IP Blocker Nginx Export (' . current_time('mysql') . ")\n";
                echo '# Total: ' . count($rows) . "\n";
                foreach ($rows as $r) {
                    echo 'deny ' . $r['ip'] . ";\n";
                }
                break;

            default:
                header('Content-Type: text/plain; charset=utf-8');
                foreach ($rows as $r) {
                    echo $r['ip'] . "\n";
                }
                break;
        }
        exit;
    }

    public function batch_block_ip() {
        $this->verify_request();

        $ip     = sanitize_text_field(wp_unslash($_POST['ip'] ?? ''));
        $reason = sanitize_text_field(wp_unslash($_POST['reason'] ?? ''));

        if ($ip === '') {
            wp_send_json_error(['message' => 'Пустой IP']);
        }
        if (!ASB_IP_Helper::is_valid_entry($ip)) {
            wp_send_json_error(['message' => "Некорректный формат: {$ip}"]);
        }

        $result = $this->plugin->block_ip_wordpress_only($ip, '(ручная блокировка WordPress)', $reason);
        if ($result) {
            wp_send_json_success(['message' => "Заблокирован: {$ip}", 'kpis' => $this->plugin->get_header_kpis()]);
        }
        wp_send_json_success(['message' => "Пропущен: {$ip}"]);
    }

    public function get_login_stats() {
        $this->verify_request();
        $stats = $this->plugin->enrich_login_stats_with_meta($this->plugin->db()->get_login_attempts_stats());
        wp_send_json_success($stats);
    }

    public function get_recent_attempts() {
        $this->verify_request();
        $stats = $this->plugin->enrich_login_stats_with_meta($this->plugin->db()->get_login_attempts_stats());
        wp_send_json_success(['recent_attempts' => $stats['recent_attempts']]);
    }

    public function cleanup_old_attempts() {
        $this->verify_request();
        $this->plugin->db()->cleanup_old_attempts(30);
        wp_send_json_success(['message' => 'Записи старше 30 дней удалены']);
    }

    public function get_block_history() {
        $this->verify_request();
        if (!isset($_POST['ip'])) {
            wp_send_json_error('IP not provided');
        }
        $ip = sanitize_text_field(wp_unslash($_POST['ip']));
        wp_send_json_success($this->plugin->db()->get_ip_history($ip));
    }

    public function get_whitelist_table() {
        $this->verify_request();

        $search = sanitize_text_field(wp_unslash($_POST['search'] ?? ''));
        $page   = max(1, intval($_POST['page'] ?? 1));

        wp_send_json_success([
            'html' => $this->plugin->render_whitelist_table_html($search, $page),
            'kpis' => $this->plugin->get_header_kpis(),
        ]);
    }

    public function batch_remove_whitelist() {
        $this->verify_request();

        $ips = $_POST['ips'] ?? [];
        if (!is_array($ips) || empty($ips)) {
            wp_send_json_error('Ничего не выбрано');
        }

        $sanitized    = array_map(static function ($v) {
            return sanitize_text_field(wp_unslash($v));
        }, $ips);
        $current_list = $this->plugin->get_whitelist_ips();
        $new_list     = array_values(array_diff($current_list, $sanitized));

        $this->plugin->save_whitelist_ips($new_list);

        wp_send_json_success([
            'message' => 'Удалено записей: ' . (count($current_list) - count($new_list)),
            'kpis'    => $this->plugin->get_header_kpis(),
        ]);
    }

    public function telegram_test() {
        $this->verify_request();

        $token   = sanitize_text_field(wp_unslash($_POST['token'] ?? get_option('asb_telegram_token', '')));
        $chat_id = sanitize_text_field(wp_unslash($_POST['chat_id'] ?? get_option('asb_telegram_chat_id', '')));
        $site    = esc_html(get_bloginfo('name'));

        $res = $this->plugin->integrations()->send_telegram_message(
            "✅ <b>[{$site}]</b> Тестовое уведомление от Advanced Security IP Blocker v" . ASB_BLOCKER_VERSION . '. Связь настроена!',
            $token,
            $chat_id
        );

        if ($res['ok']) {
            wp_send_json_success(['message' => 'Тестовое сообщение успешно отправлено в Telegram!']);
        }
        wp_send_json_error(['message' => 'Ошибка Telegram: ' . $res['error']]);
    }

    public function telegram_send_daily_now() {
        $this->verify_request();

        $token   = sanitize_text_field(wp_unslash($_POST['token'] ?? get_option('asb_telegram_token', '')));
        $chat_id = sanitize_text_field(wp_unslash($_POST['chat_id'] ?? get_option('asb_telegram_chat_id', '')));

        $res = $this->plugin->send_daily_telegram_report(true, $token, $chat_id);
        if ($res['ok']) {
            wp_send_json_success([
                'message'     => 'Отчёт со статистикой атак отправлен в Telegram!',
                'last_report' => get_option('asb_telegram_last_report', current_time('mysql')),
            ]);
        }
        wp_send_json_error(['message' => 'Ошибка Telegram: ' . $res['error']]);
    }

    public function status_quick_action() {
        $this->verify_request();

        $op = sanitize_key($_POST['op'] ?? '');
        if ($op === 'backup') {
            $this->plugin->htaccess()->create_backup();
            wp_send_json_success(['message' => 'Резервная копия .htaccess создана']);
        } elseif ($op === 'clear_cache') {
            $this->plugin->integrations()->clear_asn_cache();
            $this->plugin->cache_handler()->clear_all_caches();
            wp_send_json_success(['message' => 'Весь кеш очищен']);
        } elseif ($op === 'generate_nginx') {
            $this->plugin->htaccess()->write_nginx_rules_file();
            wp_send_json_success(['message' => 'Nginx-фрагмент пересоздан (wp-content/asb_nginx.conf)']);
        }

        wp_send_json_error(['message' => 'Неизвестная операция']);
    }

    public function get_analytics_data() {
        $this->verify_request();

        $analytics   = $this->plugin->analytics();
        $data        = $analytics->get_analytics_data($this->plugin->get_local_blocked_count());
        $total_types = array_sum($data['attacks_by_type']);
        $type_labels = [];
        $type_values = [];
        $type_rows   = [];

        foreach ($data['attacks_by_type'] as $key => $cnt) {
            $label         = $analytics->get_attack_type_label($key);
            $type_labels[] = $label;
            $type_values[] = $cnt;
            $type_rows[]   = [
                'label'   => $label,
                'count'   => $cnt,
                'percent' => $total_types > 0 ? round(($cnt / $total_types) * 100, 1) : 0,
            ];
        }

        wp_send_json_success([
            'total_attacks'          => number_format($data['total_attacks']),
            'blocked_ips_count'      => number_format($data['blocked_ips_count']),
            'unique_attackers_count' => number_format($data['unique_attackers_count']),
            'day_labels'             => array_keys($data['attacks_by_day']),
            'day_values'             => array_values($data['attacks_by_day']),
            'type_labels'            => $type_labels,
            'type_values'            => $type_values,
            'type_rows'              => $type_rows,
        ]);
    }
}
