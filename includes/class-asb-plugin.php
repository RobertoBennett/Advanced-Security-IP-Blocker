<?php
/**
 * Main Orchestrator Class: Advanced_Security_Blocker.
 *
 * Тонкий координатор, связывающий подсистемы плагина и сохраняющий
 * 100% обратную совместимость публичного API, хуков, опций и $GLOBALS['asb_instance'].
 */

defined('ABSPATH') || exit;

class Advanced_Security_Blocker {

    /** Совместимость с константой журнала атак */
    const ASB_ATTACK_LOG_KEY = ASB_Analytics::ATTACK_LOG_OPTION;

    /** Хранилище метаданных блокировок (тип атаки, локация, User-Agent, детали) */
    const BLOCK_META_OPTION = 'asb_block_meta';
    const MAX_BLOCK_META    = 2000;

    /** @var self|null */
    private static $instance = null;

    /** @var ASB_Database */
    private $db;

    /** @var ASB_Htaccess_Manager */
    private $htaccess;

    /** @var ASB_Analytics */
    private $analytics;

    /** @var ASB_Integrations */
    private $integrations;

    /** @var ASB_External_Lists */
    private $external_lists;

    /** @var ASB_Cache_Handler */
    private $cache_handler;

    /** @var ASB_Ajax_Handler */
    private $ajax_handler;

    /** @var ASB_REST_API */
    private $rest_api;

    /** @var Redis|false|null Ленивое подключение к Redis (null = ещё не пробовали) */
    private $redis = null;

    /** @var string[]|null Закешированный белый список на время запроса */
    private $whitelist_cache = null;

    /** @var array<string, bool> Кеш проверки is_ip_whitelisted($ip) на время запроса */
    private $whitelist_match_cache = [];

    /** @var string[] Журнал последней операции */
    public $log = [];

    /**
     * Возвращает единый экземпляр плагина (Singleton).
     *
     * @return self
     */
    public static function get_instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    /**
     * Конструктор: инициализирует сервисы и регистрирует хуки WordPress.
     */
    public function __construct() {
        self::$instance          = $this;
        $GLOBALS['asb_instance'] = $this;

        $this->db             = new ASB_Database();
        $this->htaccess       = new ASB_Htaccess_Manager(
            ABSPATH . '.htaccess',
            WP_CONTENT_DIR . '/security-blocker-backups/',
            WP_CONTENT_DIR . '/security-blocker-cache/'
        );
        $this->analytics      = new ASB_Analytics();
        $this->integrations   = new ASB_Integrations($this->htaccess, $this->db, $this->analytics);
        $this->external_lists = new ASB_External_Lists(
            $this->htaccess,
            WP_CONTENT_DIR . '/asb-myipms-blocked.txt',
            WP_CONTENT_DIR . '/asb-myipms-cidrs.txt'
        );
        $this->cache_handler  = new ASB_Cache_Handler();
        $this->ajax_handler   = new ASB_Ajax_Handler($this);
        $this->rest_api       = new ASB_REST_API($this);

        $this->register_hooks();
    }

    private function register_hooks() {
        // Админка и настройки (версионированная инициализация вместо тяжёлых проверок на каждом хите)
        add_action('admin_menu',            [$this, 'admin_menu']);
        add_action('admin_init',            [$this, 'maybe_initialize']);
        add_action('admin_init',            [$this, 'asb_register_settings']);
        add_action('admin_init',            [$this, 'handle_legacy_admin_requests']);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_scripts']);

        // CRON-задачи
        add_action('asb_myipms_update_event',         [$this, 'process_myipms_update']);
        add_action('asb_daily_telegram_report_event', [$this, 'send_daily_telegram_report']);

        // Защита от брутфорса и ранние проверки доступа
        add_action('wp_login_failed',      [$this, 'handle_failed_login']);
        add_action('wp_authenticate_user', [$this, 'check_blocked_ip'], 10, 2);
        add_action('init',                 [$this, 'check_ip_access'], 1);

        // AJAX и REST API
        $this->ajax_handler->register_hooks();
        add_action('rest_api_init', [$this->rest_api, 'register_routes']);

        // Жизненный цикл плагина
        $plugin_file = defined('ASB_PLUGIN_FILE') ? ASB_PLUGIN_FILE : __FILE__;
        register_activation_hook($plugin_file,   [$this, 'activate']);
        register_deactivation_hook($plugin_file, [$this, 'deactivate']);
        register_uninstall_hook($plugin_file,    [__CLASS__, 'uninstall']);
    }

    /* ==========================================================
       Доступ к подсистемам (для обработчиков и шаблонов)
    ========================================================== */

    public function db() {
        return $this->db;
    }

    public function htaccess() {
        return $this->htaccess;
    }

    public function analytics() {
        return $this->analytics;
    }

    public function integrations() {
        return $this->integrations;
    }

    public function external_lists() {
        return $this->external_lists;
    }

    public function cache_handler() {
        return $this->cache_handler;
    }

    /**
     * Ленивое подключение к Redis: соединяется ТОЛЬКО если опция включена и реально нужна.
     *
     * @return Redis|null
     */
    public function get_redis() {
        if ($this->redis !== null) {
            return $this->redis ?: null;
        }
        if (get_option('asb_redis_shared_blocklist', '0') !== '1' || !class_exists('Redis')) {
            $this->redis = false;
            return null;
        }
        try {
            $redis = new Redis();
            if ($redis->connect('127.0.0.1', 6379, 1.0)) {
                $this->redis = $redis;
                return $this->redis;
            }
        } catch (Exception $e) {
            error_log('ASB Redis connect error: ' . $e->getMessage());
        }
        $this->redis = false;
        return null;
    }

    /* ==========================================================
       Инициализация, активация, деактивация, удаление
    ========================================================== */

    public function activate() {
        $this->init_default_settings();
        $this->htaccess->ensure_directories();
        $this->db->maybe_upgrade_schema();
        update_option('asb_installed_version', ASB_BLOCKER_VERSION);
    }

    /**
     * Запускает инициализацию дефолтов и проверку БД только при смене версии.
     */
    public function maybe_initialize() {
        if (get_option('asb_installed_version') === ASB_BLOCKER_VERSION) {
            return;
        }
        $this->activate();
    }

    public function init_default_settings() {
        $defaults = [
            'asb_site_wide_blocking'      => '1',
            'asb_brute_force_enabled'     => '1',
            'asb_max_attempts'            => '5',
            'asb_time_window'             => '15',
            'asb_block_duration'          => '60',
            'asb_auto_add_to_htaccess'    => '1',
            'asb_email_notifications'     => '0',
            'asb_fail2ban_enabled'        => '0',
            'asb_external_blacklist'      => '0',
            'asb_clear_cache_enabled'     => '1',
            'asb_redis_shared_blocklist'  => '0',
            'asb_rate_limit_enabled'      => '0',
            'asb_geo_block_countries'     => '',
            'asb_telegram_token'          => '',
            'asb_telegram_chat_id'        => '',
            'asb_telegram_instant_alerts' => '1',
            'asb_telegram_daily_report'   => '0',
            'asb_telegram_report_time'    => '09:00',
            'asb_telegram_last_report'    => 'Никогда',
            'asb_cloudflare_email'        => '',
            'asb_cloudflare_api_key'      => '',
            'asb_cloudflare_zone_id'      => '',
            'asb_myipms_enabled'          => '0',
            'asb_myipms_mode'             => 'htaccess',
            'asb_myipms_schedule'         => 'hourly',
            'asb_myipms_last_update'      => 'Никогда',
            'asb_myipms_last_count'       => '0',
            'asb_blacklist_sources'       => ['myipms'],
            'asb_blacklist_source_stats'  => [],
            'asb_blocked_per_page'        => '20',
        ];

        foreach ($defaults as $key => $value) {
            if (get_option($key) === false) {
                add_option($key, $value);
            }
        }
    }

    public function create_login_attempts_table() {
        $this->db->create_login_attempts_table();
    }

    public function create_unblock_history_table() {
        $this->db->create_unblock_history_table();
    }

    public function deactivate() {
        $asn_resolver = [$this->integrations, 'get_asn_ip_ranges'];
        $this->htaccess->update_ip_rules('', $asn_resolver);
        $this->htaccess->update_login_protection('', false, false, $asn_resolver);
        $this->htaccess->update_file_protection('');
        $this->htaccess->update_bot_protection('');
        $this->external_lists->clean_rules(false);
        $this->htaccess->remove_nginx_rules_file();

        wp_clear_scheduled_hook(ASB_External_Lists::CRON_HOOK);
        wp_clear_scheduled_hook('asb_daily_telegram_report_event');
        do_action('asb_deactivate');
    }

    public static function uninstall() {
        ASB_Database::drop_tables();

        wp_clear_scheduled_hook(ASB_External_Lists::CRON_HOOK);
        wp_clear_scheduled_hook('asb_daily_telegram_report_event');
        wp_clear_scheduled_hook('asb_email_lists_update_event');

        $options = [
            'asb_installed_version', 'asb_site_wide_blocking', 'asb_dangerous_files',
            'asb_blocked_bots', 'asb_brute_force_enabled', 'asb_max_attempts',
            'asb_time_window', 'asb_block_duration', 'asb_auto_add_to_htaccess',
            'asb_email_notifications', 'asb_blocked_ips_list', 'asb_wp_blocked_ips',
            'asb_whitelist_ips', 'asb_clear_cache_enabled', 'asb_external_blacklist',
            'asb_geo_block_countries', 'asb_fail2ban_enabled', 'asb_redis_shared_blocklist',
            'asb_telegram_token', 'asb_telegram_chat_id', 'asb_telegram_instant_alerts',
            'asb_telegram_daily_report', 'asb_telegram_report_time', 'asb_telegram_last_report',
            'asb_nginx_mode', 'asb_rate_limit_enabled', 'asb_cloudflare_email',
            'asb_cloudflare_api_key', 'asb_cloudflare_zone_id', 'asb_myipms_enabled',
            'asb_myipms_mode', 'asb_myipms_schedule', 'asb_myipms_last_update',
            'asb_myipms_last_count', 'asb_myipms_source', 'asb_blacklist_sources',
            'asb_blacklist_source_stats', 'asb_blocked_per_page', self::ASB_ATTACK_LOG_KEY,
            self::BLOCK_META_OPTION,
        ];
        foreach ($options as $opt) {
            delete_option($opt);
        }

        ASB_Htaccess_Manager::strip_all_markers(ABSPATH . '.htaccess');

        foreach ([
            WP_CONTENT_DIR . '/asb-myipms-blocked.txt',
            WP_CONTENT_DIR . '/asb-myipms-cidrs.txt',
            WP_CONTENT_DIR . '/asb_nginx.conf',
        ] as $file) {
            if (file_exists($file)) {
                @unlink($file);
            }
        }

        do_action('asb_uninstall');

        foreach ([
            WP_CONTENT_DIR . '/security-blocker-backups/',
            WP_CONTENT_DIR . '/security-blocker-cache/',
        ] as $dir) {
            if (is_dir($dir)) {
                $files = glob($dir . '*');
                if (is_array($files)) {
                    foreach ($files as $f) {
                        if (is_file($f)) {
                            @unlink($f);
                        }
                    }
                }
                @unlink($dir . '.htaccess');
                @rmdir($dir);
            }
        }
    }

    /* ==========================================================
       Меню и подключение скриптов / стилей
    ========================================================== */

    public function admin_menu() {
        add_options_page(
            'Продвинутая безопасность',
            'Безопасность',
            'manage_options',
            'advanced-security-blocker',
            [$this, 'settings_page']
        );

        add_submenu_page(
            'options-general.php',
            'Аналитика атак',
            'Аналитика атак',
            'manage_options',
            'asb-analytics',
            [$this, 'analytics_page']
        );

        add_submenu_page(
            'options-general.php',
            'Cloudflare интеграция',
            'Cloudflare',
            'manage_options',
            'asb-cloudflare',
            [$this, 'cloudflare_settings_page']
        );
    }

    public function enqueue_scripts($hook) {
        if ($hook !== 'settings_page_advanced-security-blocker' && $hook !== 'settings_page_asb-analytics') {
            return;
        }

        wp_enqueue_style(
            'asb-admin-css',
            ASB_PLUGIN_URL . 'css/asb-admin.css',
            ['dashicons'],
            ASB_BLOCKER_VERSION
        );

        wp_enqueue_script(
            'chart-js',
            'https://cdn.jsdelivr.net/npm/chart.js@4.4.2/dist/chart.umd.min.js',
            [],
            '4.4.2',
            true
        );

        if ($hook === 'settings_page_advanced-security-blocker') {
            wp_enqueue_script(
                'asb-admin-js',
                ASB_PLUGIN_URL . 'js/asb-ajax-update.js',
                ['jquery'],
                ASB_BLOCKER_VERSION,
                true
            );

            wp_localize_script('asb-admin-js', 'asb_ajax', [
                'ajax_url'         => admin_url('admin-ajax.php'),
                'nonce'            => wp_create_nonce('asb_ajax_nonce'),
                'current_user_ip'  => $this->get_user_ip(),
                'blocked_per_page' => intval(get_option('asb_blocked_per_page', 20)),
            ]);
        }
    }

    /* ==========================================================
       Блокировка, разблокировка и белый список
    ========================================================== */

    public function get_user_ip() {
        return ASB_IP_Helper::get_user_ip();
    }

    public function get_current_ips() {
        return $this->htaccess->get_current_ips();
    }

    public function get_whitelist_ips() {
        if ($this->whitelist_cache === null) {
            $this->whitelist_cache = ASB_IP_Helper::parse_lines((string) get_option('asb_whitelist_ips', ''));
        }
        return $this->whitelist_cache;
    }

    public function save_whitelist_ips(array $list) {
        $clean                 = array_values(array_unique(array_filter(array_map('trim', $list))));
        $this->whitelist_cache = $clean;
        $this->whitelist_match_cache = [];
        update_option('asb_whitelist_ips', implode("\n", $clean));
    }

    public function add_to_whitelist($ip, $reason = '') {
        $list = $this->get_whitelist_ips();
        $norm = ASB_IP_Helper::normalize_entry($ip);
        foreach ($list as $existing) {
            if (ASB_IP_Helper::normalize_entry($existing) === $norm) {
                return false;
            }
        }
        $list[] = trim((string) $ip);
        $this->save_whitelist_ips($list);
        return true;
    }

    private function remove_from_whitelist($ip) {
        $list = array_values(array_diff($this->get_whitelist_ips(), [$ip]));
        $this->save_whitelist_ips($list);
    }

    public function is_ip_whitelisted($ip) {
        if (isset($this->whitelist_match_cache[$ip])) {
            return $this->whitelist_match_cache[$ip];
        }

        foreach ($this->get_whitelist_ips() as $entry) {
            if (strcasecmp($entry, $ip) === 0) {
                return $this->whitelist_match_cache[$ip] = true;
            }
            if (strpos($entry, '/') !== false && ASB_IP_Helper::ip_in_cidr($ip, $entry)) {
                return $this->whitelist_match_cache[$ip] = true;
            }
            if (preg_match('/^AS?(\d+)$/i', $entry, $m)) {
                $asn_ranges = $this->integrations->get_asn_ip_ranges($m[1]);
                if (!empty($asn_ranges)) {
                    foreach ($asn_ranges as $r) {
                        if (ASB_IP_Helper::ip_in_cidr($ip, $r)) {
                            return $this->whitelist_match_cache[$ip] = true;
                        }
                    }
                }
            }
        }

        return $this->whitelist_match_cache[$ip] = false;
    }

    /**
     * Возвращает очищенный User-Agent текущего HTTP-запроса.
     *
     * @return string
     */
    public function detect_request_user_agent() {
        $raw = isset($_SERVER['HTTP_USER_AGENT']) ? wp_unslash($_SERVER['HTTP_USER_AGENT']) : '';
        $ua  = sanitize_text_field((string) $raw);
        return strlen($ua) > 255 ? substr($ua, 0, 255) : $ua;
    }

    /**
     * Определяет нормализованный тип атаки по переданному параметру или контексту $username.
     *
     * @param string $attack_type
     * @param string $username
     * @param string $fallback
     * @return string
     */
    private function infer_attack_type($attack_type, $username = '', $fallback = 'brute_force') {
        $type = trim((string) $attack_type);
        if ($type !== '') {
            return $type;
        }
        $user_norm = strtolower(trim((string) $username));
        if (strpos($user_norm, 'waf') !== false) {
            return $user_norm;
        }
        if ($user_norm === 'bad_reputation') {
            return 'bad_reputation';
        }
        if (strpos($user_norm, 'rest api') === 0) {
            return 'rest_api';
        }
        if ($user_norm === 'cli') {
            return 'cli';
        }
        if ($user_norm === 'manual' || strpos($user_norm, 'ручная') !== false) {
            return 'manual';
        }
        return $fallback;
    }

    /**
     * Сохраняет метаданные блокировки (тип атаки, GeoIP, User-Agent, детали) в компактную опцию без autoload.
     *
     * @param string $ip
     * @param string $attack_type
     * @param string $detail
     * @param string $user_agent
     * @param string $location
     */
    public function record_block_meta($ip, $attack_type, $detail = '', $user_agent = '', $location = '') {
        $key = trim((string) $ip);
        if ($key === '') {
            return;
        }

        $meta = get_option(self::BLOCK_META_OPTION, []);
        if (!is_array($meta)) {
            $meta = [];
        }

        $existing = isset($meta[$key]) && is_array($meta[$key]) ? $meta[$key] : [];
        $ua_clean = sanitize_text_field((string) $user_agent);
        if (strlen($ua_clean) > 255) {
            $ua_clean = substr($ua_clean, 0, 255);
        }
        $loc_clean = sanitize_text_field((string) $location);
        $det_clean = sanitize_text_field((string) $detail);
        if (strlen($det_clean) > 180) {
            $det_clean = substr($det_clean, 0, 180);
        }

        // Обновляем запись, перемещая её в конец (LRU-вытеснение при переполнении)
        unset($meta[$key]);
        $meta[$key] = [
            'attack_type' => sanitize_text_field((string) $attack_type),
            'detail'      => $det_clean !== '' ? $det_clean : (string) ($existing['detail'] ?? ''),
            'ua'          => $ua_clean !== '' ? $ua_clean : (string) ($existing['ua'] ?? ''),
            'location'    => $loc_clean !== '' ? $loc_clean : (string) ($existing['location'] ?? ''),
            'time'        => current_time('Y-m-d H:i:s'),
        ];

        if (count($meta) > self::MAX_BLOCK_META) {
            $meta = array_slice($meta, -self::MAX_BLOCK_META, null, true);
        }

        update_option(self::BLOCK_META_OPTION, $meta, 'no');
    }

    /**
     * Возвращает карту метаданных всех сохранённых блокировок.
     *
     * @return array<string, array<string, string>>
     */
    public function get_block_meta_map() {
        $meta = get_option(self::BLOCK_META_OPTION, []);
        return is_array($meta) ? $meta : [];
    }

    public function block_ip_wordpress_only($ip_address, $username = '', $reason = '', $attack_type = 'manual', $user_agent = '') {
        if (!ASB_IP_Helper::is_valid_entry($ip_address)) {
            error_log("Security Blocker: Попытка заблокировать невалидную запись: {$ip_address}");
            return false;
        }

        $entry_type  = ASB_IP_Helper::get_entry_type($ip_address);
        $resolved_at = $this->infer_attack_type($attack_type, $username, 'manual');
        $location    = ($entry_type === 'IP') ? $this->integrations->format_location_for_ip($ip_address, true) : '';
        $ua_final    = trim((string) $user_agent);
        if ($ua_final === '' && $entry_type === 'IP') {
            $ua_map = $this->db->get_latest_user_agents_map(200);
            if (!empty($ua_map[$ip_address])) {
                $ua_final = $ua_map[$ip_address];
            }
        }

        $this->add_to_permanent_blocklist($ip_address);

        if ($entry_type === 'IP') {
            $this->add_to_block_file($ip_address);
            $this->db->set_ip_blocked_flag($ip_address, 1);
            $this->set_redis_block($ip_address, 31536000);
        }

        $this->record_block_meta($ip_address, $resolved_at, $reason, $ua_final, $location);
        $this->integrations->block_ip_cloudflare($ip_address, "Ручная блокировка WordPress: {$reason}");

        if (get_option('asb_email_notifications')) {
            $this->integrations->send_block_notification($ip_address, $username, 0);
        }

        $this->integrations->send_attack_telegram_alert([
            'ip'          => $ip_address,
            'attack_type' => $resolved_at,
            'block_mode'  => 'постоянно, WordPress',
            'location'    => $location,
            'user_agent'  => $ua_final,
            'details'     => $reason !== '' ? $reason : 'Ручная блокировка из панели администратора',
        ]);

        return true;
    }

    public function block_ip_address($ip_address, $username = '', $attempts = 0, $attack_type = '', $user_agent = '') {
        if (!ASB_IP_Helper::is_valid_entry($ip_address)) {
            error_log("Security Blocker: Попытка заблокировать невалидную запись: {$ip_address}");
            return false;
        }

        $entry_type     = ASB_IP_Helper::get_entry_type($ip_address);
        $block_duration = intval(get_option('asb_block_duration', 60));
        $resolved_at    = $this->infer_attack_type($attack_type, $username, 'brute_force');
        $ua_final       = trim((string) $user_agent);
        if ($ua_final === '' && !in_array($resolved_at, ['cli', 'rest_api', 'manual'], true)) {
            $ua_final = $this->detect_request_user_agent();
        }
        $location = ($entry_type === 'IP') ? $this->integrations->format_location_for_ip($ip_address, true) : '';

        if ($entry_type === 'IP') {
            $this->db->set_ip_blocked_flag($ip_address, 1);
            $this->set_redis_block($ip_address, $block_duration === 0 ? 31536000 : 86400);
        }

        if ($block_duration === 0) {
            $this->add_to_permanent_blocklist($ip_address);
            if ($entry_type === 'IP') {
                $this->add_to_block_file($ip_address);
            }
        }

        if (get_option('asb_auto_add_to_htaccess')) {
            $this->add_ip_to_htaccess($ip_address);
        }

        $details_parts = [];
        if ($username !== '') {
            $details_parts[] = 'цель/логин: ' . $username;
        }
        if ((int) $attempts > 0) {
            $details_parts[] = 'попыток: ' . (int) $attempts;
        }
        $details_str = implode(', ', $details_parts);

        $this->record_block_meta($ip_address, $resolved_at, $details_str, $ua_final, $location);

        if (get_option('asb_fail2ban_enabled')) {
            $block_type = ($block_duration === 0) ? 'PERMANENT' : 'TEMPORARY';
            error_log("asb: BLOCKED {$block_type} {$ip_address} ({$username})");
        }

        $this->integrations->block_ip_cloudflare($ip_address, "Блокировка через плагин: {$username}");

        if (get_option('asb_email_notifications')) {
            $this->integrations->send_block_notification($ip_address, $username, $attempts);
        }

        $block_type_text = ($block_duration === 0) ? 'постоянно' : ('временно, ' . $block_duration . ' мин.');
        $this->integrations->send_attack_telegram_alert([
            'ip'          => $ip_address,
            'attack_type' => $resolved_at,
            'block_mode'  => $block_type_text,
            'location'    => $location,
            'user_agent'  => $ua_final,
            'details'     => $details_str,
        ]);

        return true;
    }

    public function unblock_ip_address($ip_address, $reason = '') {
        $entry_type = ASB_IP_Helper::get_entry_type($ip_address);
        if ($entry_type === 'IP') {
            $this->db->set_ip_blocked_flag($ip_address, 0);
            $this->remove_from_block_file($ip_address);
            $this->delete_redis_block($ip_address);
        }

        $normalized_target = ASB_IP_Helper::normalize_entry($ip_address);

        $wp_list = ASB_IP_Helper::parse_lines((string) get_option('asb_wp_blocked_ips', ''));
        if (!empty($wp_list)) {
            $filtered = array_values(array_filter($wp_list, static function ($entry) use ($normalized_target) {
                return ASB_IP_Helper::normalize_entry($entry) !== $normalized_target;
            }));
            if (count($filtered) !== count($wp_list)) {
                update_option('asb_wp_blocked_ips', implode("\n", $filtered));
            }
        }

        $ht_list = ASB_IP_Helper::parse_lines($this->htaccess->get_current_ips());
        if (!empty($ht_list)) {
            $filtered = array_values(array_filter($ht_list, static function ($entry) use ($normalized_target) {
                return ASB_IP_Helper::normalize_entry($entry) !== $normalized_target;
            }));
            if (count($filtered) !== count($ht_list)) {
                $this->htaccess->update_ip_rules(implode("\n", $filtered), [$this->integrations, 'get_asn_ip_ranges']);
                $this->log = $this->htaccess->log;
            }
        }

        $user = wp_get_current_user();
        $by   = ($user && !empty($user->user_login)) ? $user->user_login : 'system';
        $this->db->record_unblock($ip_address, $reason, $by);
        $this->integrations->unblock_ip_cloudflare($ip_address);
    }

    private function set_redis_block($ip, $ttl) {
        $redis = $this->get_redis();
        if (!$redis) {
            return;
        }
        try {
            $redis->set("asb:block:{$ip}", 1, (int) $ttl);
        } catch (Exception $e) {
            error_log('ASB Redis set error: ' . $e->getMessage());
        }
    }

    private function delete_redis_block($ip) {
        $redis = $this->get_redis();
        if (!$redis) {
            return;
        }
        try {
            $redis->del("asb:block:{$ip}");
        } catch (Exception $e) {
            error_log('ASB Redis del error: ' . $e->getMessage());
        }
    }

    private function add_ip_to_htaccess($ip_address) {
        $list            = ASB_IP_Helper::parse_lines($this->htaccess->get_current_ips());
        $normalized_list = [];
        foreach ($list as $entry) {
            $normalized_list[ASB_IP_Helper::normalize_entry($entry)] = $entry;
        }
        $norm = ASB_IP_Helper::normalize_entry($ip_address);
        if (!isset($normalized_list[$norm])) {
            $list[] = $ip_address;
            $this->htaccess->update_ip_rules(implode("\n", $list), [$this->integrations, 'get_asn_ip_ranges']);
            $this->log = $this->htaccess->log;
        }
    }

    private function add_to_permanent_blocklist($ip_address) {
        $arr  = ASB_IP_Helper::parse_lines((string) get_option('asb_wp_blocked_ips', ''));
        $norm = ASB_IP_Helper::normalize_entry($ip_address);
        foreach ($arr as $existing) {
            if (ASB_IP_Helper::normalize_entry($existing) === $norm) {
                return;
            }
        }
        $arr[] = $ip_address;
        update_option('asb_wp_blocked_ips', implode("\n", $arr));
    }

    private function add_to_block_file($ip_address) {
        $file = WP_CONTENT_DIR . '/blocked-ips.txt';
        $ips  = file_exists($file) ? array_filter(array_map('trim', @file($file) ?: [])) : [];
        if (!in_array($ip_address, $ips, true)) {
            $ips[] = $ip_address;
            @file_put_contents($file, implode("\n", $ips), LOCK_EX);
        }
    }

    private function remove_from_block_file($ip_address) {
        $file = WP_CONTENT_DIR . '/blocked-ips.txt';
        if (!file_exists($file)) {
            return;
        }
        $ips = array_filter(array_map('trim', @file($file) ?: []));
        $new = array_values(array_diff($ips, [$ip_address]));
        if (count($new) !== count($ips)) {
            @file_put_contents($file, implode("\n", $new), LOCK_EX);
        }
    }

    private function is_ip_blocked_at_wp_level($ip) {
        $blocked_entries = ASB_IP_Helper::parse_lines((string) get_option('asb_wp_blocked_ips', ''));
        if (empty($blocked_entries)) {
            return false;
        }
        if (in_array($ip, $blocked_entries, true)) {
            return true;
        }

        foreach ($blocked_entries as $entry) {
            $type = ASB_IP_Helper::get_entry_type($entry);
            if ($type === 'IP' && strcasecmp($entry, $ip) === 0) {
                return true;
            }
            if ($type === 'CIDR' && ASB_IP_Helper::ip_in_cidr($ip, $entry)) {
                return true;
            }
            if ($type === 'ASN') {
                $ranges = $this->integrations->get_asn_ip_ranges($entry);
                if (!empty($ranges)) {
                    foreach ($ranges as $range) {
                        if (ASB_IP_Helper::ip_in_cidr($ip, $range)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    public function is_ip_present_in_blocklists($ip_address) {
        $norm = ASB_IP_Helper::normalize_entry($ip_address);

        foreach (ASB_IP_Helper::parse_lines((string) get_option('asb_wp_blocked_ips', '')) as $entry) {
            if (ASB_IP_Helper::normalize_entry($entry) === $norm) {
                return true;
            }
        }

        foreach (ASB_IP_Helper::parse_lines($this->htaccess->get_current_ips()) as $entry) {
            if (ASB_IP_Helper::normalize_entry($entry) === $norm) {
                return true;
            }
        }

        if (ASB_IP_Helper::get_entry_type($ip_address) === 'IP') {
            return $this->db->has_blocked_attempt($ip_address);
        }
        return false;
    }

    /* ==========================================================
       Ранние проверки доступа и защита от брутфорса
    ========================================================== */

    private function is_login_or_admin_request() {
        global $pagenow;
        if (isset($pagenow) && in_array($pagenow, ['wp-login.php', 'xmlrpc.php'], true)) {
            return true;
        }
        $uri = $_SERVER['REQUEST_URI'] ?? '';
        return (
            strpos($uri, 'wp-login.php') !== false
            || strpos($uri, 'xmlrpc.php') !== false
            || strpos($uri, '/wp-admin/') !== false
            || is_admin()
        );
    }

    public function check_ip_access() {
        if (wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
            return;
        }

        $ip = $this->get_user_ip();
        if ($this->is_ip_whitelisted($ip)) {
            return;
        }

        // 1. Брутфорс и локальные блокировки
        if (get_option('asb_brute_force_enabled')) {
            $site_wide = get_option('asb_site_wide_blocking', '1');
            if ($site_wide === '1' || $this->is_login_or_admin_request()) {
                $block_status = $this->get_ip_block_status($ip);
                if ($block_status) {
                    $this->block_access_and_die($ip, $block_status);
                }
            }
        }

        // 2. Внешние чёрные списки в режиме WP Blocking (O(log N) поиск)
        if (get_option('asb_myipms_enabled') === '1' && get_option('asb_myipms_mode') === 'wp') {
            if ($this->external_lists->is_ip_blocked($ip)) {
                $ua  = $this->detect_request_user_agent();
                $loc = $this->integrations->format_location_for_ip($ip, true);
                $this->log_attack($ip, 'myipms_blacklist', 'External Blacklist WP Block', $ua, $loc);
                $this->record_block_meta($ip, 'myipms_blacklist', 'External Blacklist WP Block', $ua, $loc);
                $this->integrations->send_attack_telegram_alert([
                    'ip'          => $ip,
                    'attack_type' => 'myipms_blacklist',
                    'block_mode'  => 'внешний чёрный список',
                    'location'    => $loc,
                    'user_agent'  => $ua,
                    'details'     => 'URI: ' . substr((string) ($_SERVER['REQUEST_URI'] ?? '/'), 0, 140),
                ], 900);
                $this->block_access_and_die($ip, [
                    'blocked' => true,
                    'type'    => 'myipms',
                    'message' => 'Ваш IP находится в черном списке угроз.',
                ]);
            }
        }

        // 3. Гео-блокировка
        $this->check_geo_blocking($ip);
    }

    private function get_ip_block_status($ip) {
        if ($this->is_ip_whitelisted($ip)) {
            return false;
        }

        if ($this->is_ip_blocked_at_wp_level($ip)) {
            return [
                'blocked' => true,
                'type'    => 'permanent',
                'message' => 'Ваш IP заблокирован.',
            ];
        }

        $redis = $this->get_redis();
        if ($redis) {
            try {
                $redis_data = $redis->get("asb:block:{$ip}");
                if ($redis_data) {
                    return [
                        'blocked' => true,
                        'type'    => 'redis',
                        'message' => 'Ваш IP временно заблокирован.',
                        'data'    => $redis_data,
                    ];
                }
            } catch (Exception $e) {
                error_log('ASB Redis get error: ' . $e->getMessage());
            }
        }

        $duration = intval(get_option('asb_block_duration', 60));
        if ($duration > 0) {
            $blocked = $this->db->get_active_temp_block($ip, $duration);
            if ($blocked) {
                $now_ts    = (int) current_time('timestamp');
                $block_ts  = (int) strtotime($blocked->attempt_time);
                $remaining = $duration - (int) floor(($now_ts - $block_ts) / 60);
                return [
                    'blocked'   => true,
                    'type'      => 'temporary',
                    'remaining' => max(1, $remaining),
                    'message'   => sprintf('Ваш IP временно заблокирован. Попробуйте снова через %d мин.', max(1, $remaining)),
                ];
            }
        }

        return false;
    }

    /**
     * Запрещает кэширование ответа блокировки на уровне WordPress-плагинов,
     * LiteSpeed, Nginx FastCGI и CDN/Cloudflare, а также снимает X-Robots-Tag,
     * чтобы исключить отравление кэша и появление noindex в поисковых системах.
     *
     * @param int $retry_after_seconds
     */
    public static function send_nocache_block_headers($retry_after_seconds = 0) {
        if (!defined('DONOTCACHEPAGE')) {
            define('DONOTCACHEPAGE', true);
        }
        if (!defined('DONOTCACHEOBJECT')) {
            define('DONOTCACHEOBJECT', true);
        }
        if (!defined('DONOTCACHEDB')) {
            define('DONOTCACHEDB', true);
        }
        if (!defined('LSCACHE_NO_CACHE')) {
            define('LSCACHE_NO_CACHE', true);
        }

        if (!headers_sent()) {
            if (function_exists('header_remove')) {
                @header_remove('X-Robots-Tag');
            }
            status_header(403);
            header('HTTP/1.1 403 Forbidden', true, 403);
            header('Content-Type: text/html; charset=utf-8', true);
            header('X-Blocked-By: ASB-Security', true);
            header('Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0', true);
            header('Pragma: no-cache', true);
            header('Expires: Wed, 11 Jan 1984 05:00:00 GMT', true);
            header('X-LiteSpeed-Cache-Control: no-cache', true);
            header('X-Accel-Expires: 0', true);
            header('CDN-Cache-Control: no-store', true);
            header('Cloudflare-CDN-Cache-Control: no-store', true);
            if ($retry_after_seconds > 0) {
                header('Retry-After: ' . (int) $retry_after_seconds, true);
            }
        }
    }

    private function block_access_and_die($ip, array $block_status) {
        $retry_after = ($block_status['type'] === 'temporary' && isset($block_status['remaining']))
            ? ((int) $block_status['remaining'] * 60)
            : 0;
        self::send_nocache_block_headers($retry_after);

        if (get_option('asb_fail2ban_enabled')) {
            error_log("asb: BLOCKED {$ip} [{$block_status['type']}]");
        }

        $message = esc_html($block_status['message'] ?? 'Доступ запрещён.');
        include ASB_PLUGIN_DIR . 'templates/block-page.php';
        exit;
    }

    private function check_geo_blocking($ip) {
        $raw = (string) get_option('asb_geo_block_countries', '');
        if ($raw === '') {
            return;
        }
        $countries = array_filter(array_map('strtoupper', array_map('trim', explode(',', $raw))));
        if (empty($countries)) {
            return;
        }

        $country = $this->integrations->get_ip_country($ip);
        if ($country && in_array(strtoupper($country), $countries, true)) {
            $ua  = $this->detect_request_user_agent();
            $loc = $this->integrations->format_location_for_ip($ip, false);
            $this->log_attack($ip, 'geo_block', $country, $ua, $loc);
            $this->record_block_meta($ip, 'geo_block', 'Страна: ' . strtoupper($country), $ua, $loc);
            $this->integrations->send_attack_telegram_alert([
                'ip'          => $ip,
                'attack_type' => 'geo_block',
                'block_mode'  => 'гео-ограничение',
                'location'    => $loc !== '' ? $loc : strtoupper($country),
                'user_agent'  => $ua,
                'details'     => 'Заблокированная страна: ' . strtoupper($country),
            ], 900);
            $this->block_access_and_die($ip, [
                'blocked' => true,
                'type'    => 'geo',
                'message' => 'Доступ из вашего региона ограничен.',
            ]);
        }
    }

    public function check_blocked_ip($user, $password) {
        if (!get_option('asb_brute_force_enabled') || is_wp_error($user)) {
            return $user;
        }
        $block_status = $this->get_ip_block_status($this->get_user_ip());
        if ($block_status) {
            return new WP_Error('ip_blocked', $block_status['message']);
        }
        return $user;
    }

    public function handle_failed_login($username) {
        if (!get_option('asb_brute_force_enabled')) {
            return;
        }

        $ip = $this->get_user_ip();
        if ($this->is_ip_whitelisted($ip)) {
            return;
        }

        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? wp_unslash($_SERVER['HTTP_USER_AGENT']) : '';
        $this->db->record_failed_attempt($ip, $username, $ua);

        $max    = max(1, intval(get_option('asb_max_attempts', 5)));
        $window = max(1, intval(get_option('asb_time_window', 15)));
        $cnt    = $this->db->count_recent_attempts($ip, $window);

        if (get_option('asb_fail2ban_enabled')) {
            error_log("asb: FAILED_LOGIN {$ip} user={$username} attempts={$cnt}/{$max}");
        }

        if ($cnt >= $max) {
            $loc = $this->integrations->format_location_for_ip($ip, true);
            $this->block_ip_address($ip, $username, $cnt, 'brute_force', $ua);
            $this->log_attack($ip, 'brute_force', "User: {$username}, Attempts: {$cnt}", $ua, $loc);
            $block_status = $this->get_ip_block_status($ip);
            if ($block_status) {
                $this->block_access_and_die($ip, $block_status);
            }
        }

        if (get_option('asb_external_blacklist') && $cnt >= 2) {
            $reputation = $this->integrations->check_external_reputation($ip);
            if (is_array($reputation) && isset($reputation['score']) && (int) $reputation['score'] < 30) {
                $loc = $this->integrations->format_location_for_ip($ip, true);
                $this->block_ip_address($ip, 'bad_reputation', 0, 'bad_reputation', $ua);
                $this->log_attack($ip, 'bad_reputation', "Score: {$reputation['score']}", $ua, $loc);
            }
        }
    }

    /* ==========================================================
       Публичные делегаты (CRON, Модули, CLI, KPI)
    ========================================================== */

    public function get_blacklist_sources_catalog() {
        return $this->external_lists->get_catalog();
    }

    public function get_enabled_blacklist_sources() {
        return $this->external_lists->get_enabled_sources();
    }

    public function process_myipms_update($single_source = null, $override_sources = null, $force = false) {
        $res       = $this->external_lists->update($this->get_whitelist_ips(), $single_source, $override_sources, $force);
        $this->log = $this->external_lists->log;
        return $res;
    }

    public function send_daily_telegram_report($force = false, $override_token = null, $override_chat_id = null) {
        if (!$force && get_option('asb_telegram_daily_report', '0') !== '1') {
            return ['ok' => false, 'error' => 'Ежедневный отчёт отключён'];
        }

        $message = $this->integrations->build_daily_telegram_report($this->get_local_blocked_count());
        $res     = $this->integrations->send_telegram_message($message, $override_token, $override_chat_id);
        if ($res['ok']) {
            update_option('asb_telegram_last_report', current_time('mysql'));
        }
        return $res;
    }

    public function log_attack($ip, $type, $target = '', $user_agent = '', $location = '') {
        $ua  = $user_agent !== '' ? $user_agent : $this->detect_request_user_agent();
        $loc = $location !== '' ? $location : $this->integrations->format_location_for_ip($ip, false);
        $this->analytics->log_attack($ip, $type, $target, $ua, $loc);
    }

    public function get_formatted_next_cron($hook) {
        $next = wp_next_scheduled($hook);
        return $next ? wp_date('d.m.Y H:i:s', $next) : 'Не запланировано';
    }

    public function get_all_blocked_ips($search = '', $page = 1, $per_page = 20) {
        $temporary = [];
        $permanent = [];
        $htaccess  = [];
        $seen      = [];

        $duration = intval(get_option('asb_block_duration', 60));
        if ($duration > 0) {
            foreach ($this->db->get_active_temp_blocks($duration) as $r) {
                $temporary[]          = ['ip' => $r->ip_address, 'last_attempt' => $r->last_attempt, 'type' => 'temporary'];
                $seen[$r->ip_address] = true;
            }
        }

        foreach (ASB_IP_Helper::parse_lines((string) get_option('asb_wp_blocked_ips', '')) as $ip) {
            if (!isset($seen[$ip])) {
                $permanent[] = ['ip' => $ip, 'last_attempt' => '—', 'type' => 'permanent'];
                $seen[$ip]   = true;
            }
        }

        foreach (ASB_IP_Helper::parse_lines($this->htaccess->get_current_ips()) as $ip) {
            if (!isset($seen[$ip])) {
                $htaccess[] = ['ip' => $ip, 'last_attempt' => '—', 'type' => 'htaccess'];
                $seen[$ip]  = true;
            }
        }

        $block_meta = $this->get_block_meta_map();
        $attack_map = $this->analytics->get_latest_attack_meta_map();
        $ua_map     = $this->db->get_latest_user_agents_map(500);

        $all = array_merge($temporary, $permanent, $htaccess);
        foreach ($all as &$item) {
            $ip_val   = $item['ip'];
            $bm       = $block_meta[$ip_val] ?? null;
            $am       = $attack_map[$ip_val] ?? null;
            $fallback = $item['type'] === 'temporary' ? 'brute_force' : ($item['type'] === 'htaccess' ? 'htaccess' : 'manual');

            $attack_key = '';
            if (is_array($bm) && !empty($bm['attack_type'])) {
                $attack_key = $bm['attack_type'];
            } elseif (is_array($am) && !empty($am['type'])) {
                $attack_key = $am['type'];
            } else {
                $attack_key = $fallback;
            }

            $meta_info = $this->analytics->get_attack_type_meta($attack_key);
            $ua        = (is_array($bm) && !empty($bm['ua']))
                ? $bm['ua']
                : ((is_array($am) && !empty($am['ua'])) ? $am['ua'] : ($ua_map[$ip_val] ?? ''));
            $location  = (is_array($bm) && !empty($bm['location']))
                ? $bm['location']
                : ((is_array($am) && !empty($am['location'])) ? $am['location'] : $this->integrations->format_location_for_ip($ip_val, false));
            $detail    = (is_array($bm) && !empty($bm['detail']))
                ? $bm['detail']
                : ((is_array($am) && !empty($am['target'])) ? $am['target'] : '');

            if ($item['last_attempt'] === '—' && is_array($bm) && !empty($bm['time'])) {
                $item['last_attempt'] = $bm['time'];
            }

            $item['attack_type']  = $meta_info['type'];
            $item['attack_label'] = $meta_info['label'];
            $item['attack_tag']   = $meta_info['tag'];
            $item['attack_badge'] = $meta_info['badge'];
            $item['detail']       = $detail;
            $item['user_agent']   = $ua;
            $item['location']     = $location;
        }
        unset($item);

        if ($search !== '') {
            $all = array_values(array_filter($all, static function ($b) use ($search) {
                return stripos($b['ip'], $search) !== false
                    || stripos($b['attack_label'], $search) !== false
                    || stripos($b['attack_tag'], $search) !== false
                    || stripos($b['location'], $search) !== false
                    || stripos($b['user_agent'], $search) !== false;
            }));
        }

        $total    = count($all);
        $per_page = max(1, (int) $per_page);
        $pages    = max(1, (int) ceil($total / $per_page));
        $page     = max(1, min((int) $page, $pages));
        $paged    = array_slice($all, ($page - 1) * $per_page, $per_page);

        return [
            'blocks'       => $paged,
            'all'          => $all,
            'total'        => $total,
            'pages'        => $pages,
            'current_page' => $page,
        ];
    }

    /**
     * Обогащает статистику попыток входа (Топ IP и Последние попытки) типом атаки и GeoIP-локацией
     * без сетевых запросов (использует только локальный кеш и журнал).
     *
     * @param array $stats
     * @return array
     */
    public function enrich_login_stats_with_meta(array $stats) {
        $block_meta = $this->get_block_meta_map();
        $attack_map = $this->analytics->get_latest_attack_meta_map();

        if (!empty($stats['top_ips']) && is_array($stats['top_ips'])) {
            foreach ($stats['top_ips'] as $row) {
                $ip         = (string) ($row->ip_address ?? '');
                $bm         = $block_meta[$ip] ?? null;
                $am         = $attack_map[$ip] ?? null;
                $attack_key = (is_array($bm) && !empty($bm['attack_type']))
                    ? $bm['attack_type']
                    : ((is_array($am) && !empty($am['type'])) ? $am['type'] : (!empty($row->is_blocked) ? 'brute_force' : 'login_fail'));
                $meta       = $this->analytics->get_attack_type_meta($attack_key);
                $loc        = (is_array($bm) && !empty($bm['location']))
                    ? $bm['location']
                    : ((is_array($am) && !empty($am['location'])) ? $am['location'] : $this->integrations->format_location_for_ip($ip, false));

                $row->attack_type  = $meta['type'];
                $row->attack_label = $meta['label'];
                $row->attack_tag   = $meta['tag'];
                $row->attack_badge = $meta['badge'];
                $row->location     = $loc;
            }
        }

        if (!empty($stats['recent_attempts']) && is_array($stats['recent_attempts'])) {
            foreach ($stats['recent_attempts'] as $row) {
                $ip         = (string) ($row->ip_address ?? '');
                $bm         = $block_meta[$ip] ?? null;
                $am         = $attack_map[$ip] ?? null;
                $attack_key = !empty($row->blocked)
                    ? ((is_array($bm) && !empty($bm['attack_type'])) ? $bm['attack_type'] : ((is_array($am) && !empty($am['type'])) ? $am['type'] : 'brute_force'))
                    : 'login_fail';
                $meta       = $this->analytics->get_attack_type_meta($attack_key);
                $loc        = (is_array($bm) && !empty($bm['location']))
                    ? $bm['location']
                    : ((is_array($am) && !empty($am['location'])) ? $am['location'] : $this->integrations->format_location_for_ip($ip, false));

                $row->attack_type  = $meta['type'];
                $row->attack_label = $meta['label'];
                $row->attack_tag   = $meta['tag'];
                $row->attack_badge = $meta['badge'];
                $row->location     = $loc;
            }
        }

        return $stats;
    }

    public function get_local_blocked_count() {
        $data = $this->get_all_blocked_ips('', 1, 1);
        return (int) $data['total'];
    }

    public function get_header_kpis() {
        $stats = $this->db->get_login_attempts_stats();
        return [
            'total_blocked'   => $this->get_local_blocked_count(),
            'attacks_24h'     => (int) $stats['total_attempts'],
            'external_count'  => (int) get_option('asb_myipms_last_count', 0),
            'whitelist_count' => count($this->get_whitelist_ips()),
        ];
    }

    /* ==========================================================
       Fallback GET/POST обработчики админки (с CSRF-защитой)
    ========================================================== */

    public function handle_legacy_admin_requests() {
        if (!current_user_can('manage_options')) {
            return;
        }

        if (isset($_POST['submit_manual_block'])) {
            check_admin_referer('security_blocker_update');
            $ip     = sanitize_text_field(wp_unslash($_POST['manual_block_ip'] ?? ''));
            $reason = sanitize_text_field(wp_unslash($_POST['block_reason'] ?? ''));
            if ($ip !== '' && ASB_IP_Helper::is_valid_entry($ip)) {
                $this->block_ip_wordpress_only($ip, 'manual', $reason);
            }
            wp_safe_redirect(admin_url('options-general.php?page=advanced-security-blocker#tab-manage-blocks'));
            exit;
        }

        if (!isset($_GET['page']) || $_GET['page'] !== 'advanced-security-blocker') {
            return;
        }

        if (isset($_GET['unblock_ip'])) {
            check_admin_referer('unblock_ip');
            $this->unblock_ip_address(sanitize_text_field(wp_unslash($_GET['unblock_ip'])), 'Разблокировано администратором');
            wp_safe_redirect(admin_url('options-general.php?page=advanced-security-blocker#tab-manage-blocks'));
            exit;
        }

        if (isset($_POST['submit_whitelist'])) {
            check_admin_referer('security_blocker_update');
            $ip     = sanitize_text_field(wp_unslash($_POST['whitelist_ip'] ?? ''));
            $reason = sanitize_text_field(wp_unslash($_POST['whitelist_reason'] ?? ''));
            if ($ip !== '' && ASB_IP_Helper::is_valid_entry($ip)) {
                $this->add_to_whitelist($ip, $reason);
            }
            wp_safe_redirect(admin_url('options-general.php?page=advanced-security-blocker#tab-whitelist'));
            exit;
        }

        if (isset($_GET['remove_whitelist'])) {
            check_admin_referer('remove_whitelist');
            $this->remove_from_whitelist(sanitize_text_field(wp_unslash($_GET['remove_whitelist'])));
            wp_safe_redirect(admin_url('options-general.php?page=advanced-security-blocker#tab-whitelist'));
            exit;
        }

        if (isset($_GET['backup'])) {
            check_admin_referer('asb_admin_action');
            $this->htaccess->create_backup();
            wp_safe_redirect(admin_url('options-general.php?page=advanced-security-blocker#tab-status'));
            exit;
        }

        if (isset($_GET['clear_cache'])) {
            check_admin_referer('asb_admin_action');
            $this->integrations->clear_asn_cache();
            $this->cache_handler->clear_all_caches();
            wp_safe_redirect(admin_url('options-general.php?page=advanced-security-blocker#tab-status'));
            exit;
        }

        if (isset($_GET['generate_nginx'])) {
            check_admin_referer('asb_admin_action');
            $this->htaccess->write_nginx_rules_file();
            wp_safe_redirect(admin_url('options-general.php?page=advanced-security-blocker#tab-status'));
            exit;
        }
    }

    /* ==========================================================
       Рендер шаблонов админ-панели и подстраниц
    ========================================================== */

    public function render_blocked_ips_table_html($search = '', $page = 1, $per_page = null) {
        if ($per_page === null) {
            $per_page = intval(get_option('asb_blocked_per_page', 20));
        }
        $allowed_limits = [10, 20, 50, 100, 200, 500];
        if (!in_array($per_page, $allowed_limits, true)) {
            $per_page = 20;
        }

        $data  = $this->get_all_blocked_ips($search, $page, $per_page);
        $page  = $data['current_page'];
        $pages = $data['pages'];

        ob_start();
        include ASB_PLUGIN_DIR . 'templates/blocked-ips-table.php';
        return ob_get_clean();
    }

    public function render_whitelist_table_html($search = '', $page = 1) {
        $per_page  = 20;
        $whitelist = $this->get_whitelist_ips();

        if ($search !== '') {
            $whitelist = array_values(array_filter($whitelist, static function ($ip) use ($search) {
                return stripos($ip, $search) !== false;
            }));
        }

        $total      = count($whitelist);
        $pages      = max(1, (int) ceil($total / $per_page));
        $page       = max(1, min((int) $page, $pages));
        $paged_data = array_slice($whitelist, ($page - 1) * $per_page, $per_page);

        ob_start();
        include ASB_PLUGIN_DIR . 'templates/whitelist-table.php';
        return ob_get_clean();
    }

    public function settings_page() {
        if (!current_user_can('manage_options')) {
            return;
        }

        $asb               = $this;
        $current_ips       = $this->htaccess->get_current_ips();
        $current_whitelist = $this->htaccess->get_current_login_whitelist();
        $current_files     = (string) get_option('asb_dangerous_files', '');
        $current_bots      = (string) get_option('asb_blocked_bots', '');
        $current_user_ip   = $this->get_user_ip();
        $current_prot      = $this->htaccess->get_current_protection_settings();
        $login_stats       = $this->enrich_login_stats_with_meta($this->db->get_login_attempts_stats());
        $unblock_history   = $this->db->get_unblock_history(20);
        $kpis              = $this->get_header_kpis();
        $sources_catalog   = $this->external_lists->get_catalog();
        $enabled_sources   = $this->external_lists->get_enabled_sources();
        $source_stats      = get_option('asb_blacklist_source_stats', []);
        if (!is_array($source_stats)) {
            $source_stats = [];
        }
        $blocked_per_page  = intval(get_option('asb_blocked_per_page', 20));
        $redis_connected   = $this->get_redis() !== null;

        include ASB_PLUGIN_DIR . 'templates/admin-settings.php';
    }

    /* ---------------- Cloudflare Standalone Settings (Compatibility) ---------------- */

    public function asb_register_settings() {
        register_setting('asb_cloudflare_settings', ASB_Integrations::CF_EMAIL_KEY, ['sanitize_callback' => 'sanitize_email']);
        register_setting('asb_cloudflare_settings', ASB_Integrations::CF_API_KEY,   ['sanitize_callback' => 'sanitize_text_field']);
        register_setting('asb_cloudflare_settings', ASB_Integrations::CF_ZONE_ID,   ['sanitize_callback' => 'sanitize_text_field']);

        add_settings_section('asb_cloudflare_section', 'Cloudflare Integration Settings', null, 'asb_cloudflare');
        add_settings_field(ASB_Integrations::CF_EMAIL_KEY, 'Cloudflare Email',          [$this, 'cf_email_callback'],   'asb_cloudflare', 'asb_cloudflare_section');
        add_settings_field(ASB_Integrations::CF_API_KEY,   'Cloudflare Global API Key', [$this, 'cf_api_key_callback'], 'asb_cloudflare', 'asb_cloudflare_section');
        add_settings_field(ASB_Integrations::CF_ZONE_ID,   'Cloudflare Zone ID',        [$this, 'cf_zone_id_callback'], 'asb_cloudflare', 'asb_cloudflare_section');
    }

    public function cf_email_callback() {
        $value = (string) get_option(ASB_Integrations::CF_EMAIL_KEY, '');
        echo '<input type="email" name="' . esc_attr(ASB_Integrations::CF_EMAIL_KEY) . '" value="' . esc_attr($value) . '" class="regular-text" />';
    }

    public function cf_api_key_callback() {
        $value = (string) get_option(ASB_Integrations::CF_API_KEY, '');
        echo '<input type="password" name="' . esc_attr(ASB_Integrations::CF_API_KEY) . '" value="' . esc_attr($value) . '" class="regular-text" />';
    }

    public function cf_zone_id_callback() {
        $value = (string) get_option(ASB_Integrations::CF_ZONE_ID, '');
        echo '<input type="text" name="' . esc_attr(ASB_Integrations::CF_ZONE_ID) . '" value="' . esc_attr($value) . '" class="regular-text" />';
    }

    public function cloudflare_settings_page() {
        if (!current_user_can('manage_options')) {
            return;
        }
        include ASB_PLUGIN_DIR . 'templates/cloudflare-page.php';
    }

    public function analytics_page() {
        if (!current_user_can('manage_options')) {
            wp_die('Недостаточно прав');
        }
        $data        = $this->analytics->get_analytics_data($this->get_local_blocked_count());
        $day_labels  = array_keys($data['attacks_by_day']);
        $day_values  = array_values($data['attacks_by_day']);
        $type_labels = [];
        $type_values = [];
        foreach ($data['attacks_by_type'] as $k => $v) {
            $type_labels[] = $this->analytics->get_attack_type_label($k);
            $type_values[] = $v;
        }
        include ASB_PLUGIN_DIR . 'templates/analytics-page.php';
    }
}
