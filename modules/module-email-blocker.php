<?php
/**
 * ASB Module: Email & Domain Blocker
 *
 * Интеграция Simple Domain Blocker + внешние базы одноразовых/спам доменов + MX + StopForumSpam.
 * Оптимизации рефакторинга:
 * - O(log N) бинарный поиск по отсортированному файлу доменов (~4 КБ RAM вместо загрузки 2+ МБ на каждый запрос);
 * - единый HTTP-клиент ASB_Http_Client;
 * - вынесенные кешируемые JS-файлы (asb-module-email.js и asb-email-front.js) без inline <script>;
 * - защита публичного AJAX-эндпоинта от злоупотреблений (rate limit + nonce).
 */

defined('ABSPATH') || exit;

class ASB_Module_Email_Blocker {

    // Оригинальные опции Simple Domain Blocker (100% обратная совместимость)
    private $opt_black = 'sdb_blocked_list';
    private $opt_white = 'sdb_allowed_list';
    private $opt_mode  = 'sdb_mode_strict'; // 1 = Белый список (строгий), 0 = Чёрный список

    // Дополнительные опции модуля
    private $opt_live_check   = 'sdb_live_check_enabled';
    private $opt_mx_check     = 'sdb_mx_check_enabled';
    private $opt_sfs_check    = 'sdb_sfs_check_enabled';
    private $opt_ext_enabled  = 'sdb_ext_enabled';
    private $opt_ext_sources  = 'sdb_ext_sources';
    private $opt_ext_schedule = 'sdb_ext_schedule';
    private $opt_ext_updated  = 'sdb_ext_last_update';
    private $opt_ext_count    = 'sdb_ext_last_count';
    private $opt_ext_stats    = 'sdb_ext_source_stats';
    private $opt_init_ver     = 'sdb_module_init_ver';

    /** @var string */
    private $cache_dir;

    /** @var string */
    private $blocklist_file;

    /** @var string[] */
    public $log = [];

    /** @var string[] */
    private $popular_domains = [
        '@gmail.com', '@yandex.ru', '@ya.ru', '@mail.ru', '@bk.ru', '@inbox.ru',
        '@list.ru', '@rambler.ru', '@yahoo.com', '@hotmail.com', '@outlook.com',
        '@icloud.com', '@protonmail.com', '@proton.me', '@vk.com', '@live.com',
    ];

    public function __construct() {
        $this->cache_dir      = WP_CONTENT_DIR . '/security-blocker-cache/';
        $this->blocklist_file = $this->cache_dir . 'asb-email-blocklist.txt';

        add_action('admin_init',            [$this, 'init_defaults']);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_scripts']);

        // Встраивание вкладки и статуса в главную панель ASB
        add_action('asb_render_tab_buttons',  [$this, 'render_tab_button'], 10);
        add_action('asb_render_tab_contents', [$this, 'render_tab_content'], 10, 1);
        add_action('asb_render_status_items', [$this, 'render_status_item'], 10);
        add_action('asb_deactivate',          [$this, 'on_deactivate']);

        // CRON обновления внешних баз доменов
        add_action('asb_email_lists_update_event', [$this, 'process_external_email_update']);

        // AJAX в админке
        add_action('wp_ajax_asb_email_save_settings', [$this, 'ajax_save_settings']);
        add_action('wp_ajax_asb_email_save_list',     [$this, 'ajax_save_list']);
        add_action('wp_ajax_asb_email_update_lists',  [$this, 'ajax_update_lists']);
        add_action('wp_ajax_asb_email_clear_lists',   [$this, 'ajax_clear_lists']);
        add_action('wp_ajax_asb_email_test_address',  [$this, 'ajax_test_address']);

        // AJAX на фронтенде и форме регистрации (Live-проверка email)
        add_action('wp_ajax_asb_email_front_check',        [$this, 'ajax_front_check']);
        add_action('wp_ajax_nopriv_asb_email_front_check', [$this, 'ajax_front_check']);

        // Подключение фронтенд-скрипта (сайт + wp-login.php)
        add_action('wp_enqueue_scripts',    [$this, 'enqueue_frontend_script']);
        add_action('login_enqueue_scripts', [$this, 'enqueue_frontend_script']);

        // Серверные проверки регистраций и комментариев
        add_filter('registration_errors', [$this, 'check_registration'], 10, 3);
        add_filter('preprocess_comment',  [$this, 'check_comment'], 10, 1);
    }

    public function init_defaults() {
        $ver = defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1';
        if (get_option($this->opt_init_ver) === $ver) {
            return;
        }

        $defaults = [
            $this->opt_black        => [],
            $this->opt_white        => [],
            $this->opt_mode         => 0,
            $this->opt_live_check   => '1',
            $this->opt_mx_check     => '0',
            $this->opt_sfs_check    => '0',
            $this->opt_ext_enabled  => '0',
            $this->opt_ext_sources  => ['disposable_conf'],
            $this->opt_ext_schedule => 'daily',
            $this->opt_ext_updated  => 'Никогда',
            $this->opt_ext_count    => '0',
            $this->opt_ext_stats    => [],
        ];
        foreach ($defaults as $key => $val) {
            if (get_option($key) === false) {
                add_option($key, $val);
            }
        }
        update_option($this->opt_init_ver, $ver);
    }

    public function on_deactivate() {
        wp_clear_scheduled_hook('asb_email_lists_update_event');
    }

    public function enqueue_admin_scripts($hook) {
        if ($hook !== 'settings_page_advanced-security-blocker') {
            return;
        }
        $ver = defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1';
        wp_enqueue_script(
            'asb-module-email-js',
            ASB_PLUGIN_URL . 'js/asb-module-email.js',
            ['jquery', 'asb-admin-js'],
            $ver,
            true
        );
        wp_localize_script('asb-module-email-js', 'asb_email_cfg', [
            'popular_domains' => $this->popular_domains,
        ]);
    }

    public function enqueue_frontend_script() {
        if (get_option($this->opt_live_check, '1') !== '1') {
            return;
        }
        $ver = defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1';
        wp_enqueue_script(
            'asb-email-front-js',
            ASB_PLUGIN_URL . 'js/asb-email-front.js',
            ['jquery'],
            $ver,
            true
        );
        wp_localize_script('asb-email-front-js', 'asb_email_front', [
            'ajax_url' => admin_url('admin-ajax.php'),
            'nonce'    => wp_create_nonce('asb_email_front_nonce'),
        ]);
    }

    private function verify_admin_ajax() {
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Нет прав']);
        }
        check_ajax_referer('asb_ajax_nonce', 'nonce');
    }

    /* ==========================================================
       Каталог внешних источников доменов одноразовых/спам почт
    ========================================================== */

    public function get_sources_catalog() {
        return [
            'disposable_conf' => [
                'name'        => 'Disposable Email Domains (Official)',
                'description' => 'Курируемый список одноразовых почт (10minutemail, tempmail и аналоги). Минимум ложных срабатываний.',
                'url'         => 'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf',
                'format'      => 'lines',
                'badge'       => '~4 000 доменов',
                'recommended' => true,
            ],
            'disposable_ivolo' => [
                'name'        => 'Disposable Domains (ivolo JSON)',
                'description' => 'Популярная открытая база временных почтовых доменов в формате JSON.',
                'url'         => 'https://raw.githubusercontent.com/ivolo/disposable-email-domains/master/index.json',
                'format'      => 'json',
                'badge'       => '~3 500 доменов',
                'recommended' => true,
            ],
            'disposable_31' => [
                'name'        => 'Disposable Domains Multi-List',
                'description' => 'Объединяет более 30 открытых списков временных почт с очисткой от легитимных провайдеров.',
                'url'         => 'https://raw.githubusercontent.com/shrinathsnayak/disposable-domains/main/disposable_domains.txt',
                'format'      => 'lines',
                'badge'       => 'Агрегатор 30+ баз',
                'recommended' => true,
            ],
            'disposable_mega' => [
                'name'        => 'Disposable Email Mega List',
                'description' => 'Крупнейший ежедневно обновляемый агрегатор одноразовых и фейковых почтовых доменов.',
                'url'         => 'https://raw.githubusercontent.com/eramitgupta/disposable-email/main/disposable_email.txt',
                'format'      => 'lines',
                'badge'       => '100 000+ доменов',
                'recommended' => true,
            ],
            'sfs_toxic_domains' => [
                'name'        => 'StopForumSpam Toxic Domains',
                'description' => 'Домены, замеченные в массовых спам-регистрациях. Включайте при сильном спаме (доверенные почтовики защищены).',
                'url'         => 'https://www.stopforumspam.com/downloads/toxic_domains_whole.txt',
                'format'      => 'lines',
                'badge'       => '~85 000 доменов',
                'recommended' => false,
            ],
        ];
    }

    private function get_enabled_sources() {
        $catalog = $this->get_sources_catalog();
        $saved   = get_option($this->opt_ext_sources, ['disposable_conf']);
        if (!is_array($saved)) {
            $saved = ['disposable_conf'];
        }
        return array_values(array_intersect($saved, array_keys($catalog)));
    }

    private function schedule_cron() {
        wp_clear_scheduled_hook('asb_email_lists_update_event');
        if (get_option($this->opt_ext_enabled, '0') !== '1') {
            return;
        }
        $schedule = (string) get_option($this->opt_ext_schedule, 'daily');
        if (!in_array($schedule, ['twicedaily', 'daily', 'weekly'], true)) {
            $schedule = 'daily';
        }
        wp_schedule_event(time() + 120, $schedule, 'asb_email_lists_update_event');
    }

    private function get_next_cron_label() {
        $next = wp_next_scheduled('asb_email_lists_update_event');
        return $next ? wp_date('d.m.Y H:i:s', $next) : 'Не запланировано';
    }

    private function get_source_cache_file($key) {
        $safe = preg_replace('/[^a-z0-9_\-]/i', '', (string) $key);
        return $this->cache_dir . 'email_src_' . $safe . '.txt';
    }

    private function get_safe_trusted_domains() {
        $trusted = [];
        foreach ($this->popular_domains as $d) {
            $trusted[ltrim(strtolower($d), '@')] = true;
        }
        $white = get_option($this->opt_white, []);
        if (is_array($white)) {
            foreach ($white as $item) {
                $item = strtolower(trim((string) $item));
                if ($item === '') {
                    continue;
                }
                if (strpos($item, '@') === 0) {
                    $trusted[ltrim($item, '@')] = true;
                } elseif (strpos($item, '@') === false) {
                    $trusted[$item] = true;
                }
            }
        }
        return $trusted;
    }

    private function sanitize_domain($raw) {
        $d = ltrim(strtolower(trim((string) $raw)), '@.');
        if ($d === '' || strlen($d) > 253 || strpos($d, '.') === false) {
            return false;
        }
        return preg_match('/^[a-z0-9][a-z0-9\-\.]+[a-z0-9]$/', $d) ? $d : false;
    }

    private function parse_feed($raw, $format = 'lines') {
        $domains = [];
        if ($format === 'json') {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                foreach ($decoded as $item) {
                    if (is_string($item)) {
                        $clean = $this->sanitize_domain($item);
                        if ($clean !== false) {
                            $domains[$clean] = true;
                        }
                    }
                }
            }
            return array_keys($domains);
        }

        $lines = preg_split('/\r\n|\r|\n/', (string) $raw);
        if (!is_array($lines)) {
            return [];
        }
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || $line[0] === ';' || strpos($line, '//') === 0) {
                continue;
            }
            $clean = $this->sanitize_domain($line);
            if ($clean !== false) {
                $domains[$clean] = true;
            }
        }
        return array_keys($domains);
    }

    public function process_external_email_update($single_source = null, $override_sources = null, $force = false) {
        if (!$force && get_option($this->opt_ext_enabled, '0') !== '1') {
            return 'Автообновление баз E-mail отключено';
        }

        if (!is_dir($this->cache_dir)) {
            wp_mkdir_p($this->cache_dir);
            @file_put_contents($this->cache_dir . '.htaccess', "Order deny,allow\nDeny from all\n");
        }

        $this->log = [];
        $catalog   = $this->get_sources_catalog();
        $enabled   = is_array($override_sources)
            ? array_values(array_intersect($override_sources, array_keys($catalog)))
            : $this->get_enabled_sources();

        if ($single_source && isset($catalog[$single_source]) && !in_array($single_source, $enabled, true)) {
            $enabled[] = $single_source;
        }

        if (empty($enabled)) {
            if (file_exists($this->blocklist_file)) {
                @unlink($this->blocklist_file);
            }
            update_option($this->opt_ext_count, 0);
            $this->log[] = 'Источники не выбраны — файл внешней базы очищен.';
            return true;
        }

        $to_fetch = ($single_source && isset($catalog[$single_source])) ? [$single_source] : $enabled;
        $stats    = get_option($this->opt_ext_stats, []);
        if (!is_array($stats)) {
            $stats = [];
        }

        $this->log[] = 'Обновление баз E-mail доменов (' . current_time('mysql') . ')';

        foreach ($to_fetch as $key) {
            $meta        = $catalog[$key];
            $this->log[] = 'Источник: ' . $meta['name'];
            $raw         = ASB_Http_Client::get($meta['url'], ['timeout' => 25]);
            $cache_file  = $this->get_source_cache_file($key);

            if ($raw !== false) {
                $domains = $this->parse_feed($raw, $meta['format']);
                if (!empty($domains)) {
                    @file_put_contents($cache_file, implode("\n", $domains), LOCK_EX);
                    $stats[$key] = [
                        'count'   => count($domains),
                        'updated' => current_time('d.m.Y H:i'),
                        'status'  => 'ok',
                    ];
                    $this->log[] = '  ✓ Загружено доменов: ' . count($domains);
                    continue;
                }
            }

            if (file_exists($cache_file) && filesize($cache_file) > 0) {
                $this->log[]           = '  ⚠ Недоступен, сохранён локальный кеш источника';
                $stats[$key]['status'] = 'cached';
            } else {
                $stats[$key] = [
                    'count'   => 0,
                    'updated' => current_time('d.m.Y H:i'),
                    'status'  => 'error',
                ];
                $this->log[] = '  ✗ Ошибка загрузки ' . $meta['url'];
            }
        }

        update_option($this->opt_ext_stats, $stats);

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
                $d = trim($line);
                if ($d !== '') {
                    $merged[$d] = true;
                }
            }
            fclose($fp);
        }

        if (empty($merged)) {
            return 'Не удалось загрузить данные ни из одного источника';
        }

        $trusted  = $this->get_safe_trusted_domains();
        $excluded = 0;
        foreach (array_keys($trusted) as $td) {
            if (isset($merged[$td])) {
                unset($merged[$td]);
                $excluded++;
            }
        }
        if ($excluded > 0) {
            $this->log[] = "Исключено доверенных доменов: {$excluded}";
        }

        $final_list = array_keys($merged);
        if (!ASB_IP_Helper::write_sorted_file($this->blocklist_file, $final_list)) {
            return 'Не удалось записать файл ' . basename($this->blocklist_file);
        }

        update_option($this->opt_ext_updated, current_time('mysql'));
        update_option($this->opt_ext_count, count($final_list));
        $this->log[] = 'Итого в локальной базе блокировки: ' . count($final_list) . ' уникальных доменов.';
        return true;
    }

    /* ==========================================================
       Центральная логика проверки E-mail
    ========================================================== */

    private function match_email_rule($email, $domain, $rule) {
        $rule = strtolower(trim((string) $rule));
        if ($rule === '') {
            return false;
        }

        if (strpos($rule, '@') !== false && strpos($rule, '@') > 0) {
            return $email === $rule;
        }

        $rule_domain = ltrim($rule, '@.');
        if ($rule_domain === '') {
            return false;
        }
        if ($domain === $rule_domain) {
            return true;
        }

        $suffix = '.' . $rule_domain;
        return strlen($domain) > strlen($suffix) && substr($domain, -strlen($suffix)) === $suffix;
    }

    /**
     * Проверяет домен (и его родительские домены) по отсортированной внешней базе за O(log N) без загрузки в RAM.
     */
    private function is_domain_in_external_blocklist($domain) {
        if (get_option($this->opt_ext_enabled, '0') !== '1') {
            return false;
        }
        if (ASB_IP_Helper::file_contains_line($this->blocklist_file, $domain)) {
            return true;
        }
        $parts = explode('.', $domain);
        while (count($parts) > 2) {
            array_shift($parts);
            $parent = implode('.', $parts);
            if (ASB_IP_Helper::file_contains_line($this->blocklist_file, $parent)) {
                return true;
            }
        }
        return false;
    }

    private function has_valid_mx($domain) {
        $cache_key = 'asb_mx_' . md5($domain);
        $cached    = get_transient($cache_key);
        if ($cached !== false) {
            return $cached === '1';
        }
        $ok = function_exists('checkdnsrr')
            ? (@checkdnsrr($domain, 'MX') || @checkdnsrr($domain, 'A'))
            : true;
        set_transient($cache_key, $ok ? '1' : '0', DAY_IN_SECONDS);
        return $ok;
    }

    private function is_email_in_stopforumspam($email) {
        $hash      = md5($email);
        $cache_key = 'asb_sfs_em_' . $hash;
        $cached    = get_transient($cache_key);
        if ($cached !== false) {
            return $cached === '1';
        }

        $json = ASB_Http_Client::get_json('https://api.stopforumspam.org/api?emailhash=' . $hash . '&json', ['timeout' => 4]);
        $bad  = is_array($json) && !empty($json['email']['appears']) && (int) $json['email']['appears'] > 0;
        set_transient($cache_key, $bad ? '1' : '0', DAY_IN_SECONDS);
        return $bad;
    }

    public function evaluate_email($raw_email) {
        $email = strtolower(trim(sanitize_email((string) $raw_email)));
        if (!is_email($email)) {
            return ['allowed' => false, 'reason' => 'Некорректный формат Email.'];
        }

        $at_pos = strrpos($email, '@');
        $domain = $at_pos !== false ? substr($email, $at_pos + 1) : '';
        if ($domain === '') {
            return ['allowed' => false, 'reason' => 'Некорректный домен Email.'];
        }

        $mode      = intval(get_option($this->opt_mode, 0));
        $whitelist = get_option($this->opt_white, []);

        if ($mode === 1) {
            $matched = false;
            if (is_array($whitelist)) {
                foreach ($whitelist as $allowed) {
                    if ($this->match_email_rule($email, $domain, $allowed)) {
                        $matched = true;
                        break;
                    }
                }
            }
            if (!$matched) {
                return [
                    'allowed' => false,
                    'reason'  => 'Регистрация возможна только с разрешённых почтовых доменов.',
                ];
            }
        } else {
            if (is_array($whitelist)) {
                foreach ($whitelist as $allowed) {
                    if ($this->match_email_rule($email, $domain, $allowed)) {
                        return ['allowed' => true, 'reason' => 'Разрешён (в белом списке).'];
                    }
                }
            }

            $blacklist = get_option($this->opt_black, []);
            if (is_array($blacklist)) {
                foreach ($blacklist as $blocked) {
                    if ($this->match_email_rule($email, $domain, $blocked)) {
                        return ['allowed' => false, 'reason' => 'Этот почтовый домен или адрес заблокирован администратором.'];
                    }
                }
            }

            if ($this->is_domain_in_external_blocklist($domain)) {
                return ['allowed' => false, 'reason' => 'Использование временной (одноразовой) или спам-почты запрещено.'];
            }
        }

        if (get_option($this->opt_mx_check, '0') === '1' && !$this->has_valid_mx($domain)) {
            return ['allowed' => false, 'reason' => 'Указанный почтовый домен не существует (отсутствует MX-запись).'];
        }

        if (get_option($this->opt_sfs_check, '0') === '1' && $this->is_email_in_stopforumspam($email)) {
            return ['allowed' => false, 'reason' => 'Этот Email найден в глобальной спам-базе StopForumSpam.'];
        }

        return ['allowed' => true, 'reason' => 'Email разрешён.'];
    }

    private function log_blocked_email($email, $reason) {
        if (!empty($GLOBALS['asb_instance']) && method_exists($GLOBALS['asb_instance'], 'log_attack')) {
            $ip = ASB_IP_Helper::get_user_ip();
            $GLOBALS['asb_instance']->log_attack($ip, 'email_block', $email . ' (' . $reason . ')');
        }
    }

    /* ==========================================================
       Фронтенд Live-проверка и серверные фильтры WP
    ========================================================== */

    public function ajax_front_check() {
        // Мягкая проверка nonce (если передан) + защита от злоупотребления DNS/API (25 запросов/мин с IP)
        if (isset($_POST['nonce']) && !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['nonce'])), 'asb_email_front_nonce')) {
            wp_send_json_error(['message' => 'Сессия истекла. Обновите страницу.']);
        }

        $ip       = ASB_IP_Helper::get_user_ip();
        $rl_key   = 'asb_em_rl_' . md5($ip);
        $rl_count = (int) get_transient($rl_key);
        if ($rl_count >= 25) {
            wp_send_json_error(['message' => 'Слишком много проверок. Подождите минуту.']);
        }
        set_transient($rl_key, $rl_count + 1, MINUTE_IN_SECONDS);

        $email = isset($_POST['email']) ? wp_unslash($_POST['email']) : '';
        $eval  = $this->evaluate_email($email);
        if ($eval['allowed']) {
            wp_send_json_success(['message' => $eval['reason']]);
        }
        wp_send_json_error(['message' => $eval['reason']]);
    }

    public function check_registration($errors, $sanitized_user_login, $user_email) {
        $eval = $this->evaluate_email($user_email);
        if (!$eval['allowed']) {
            $this->log_blocked_email($user_email, 'Регистрация');
            $errors->add('domain_blocked', '<strong>ОШИБКА</strong>: ' . esc_html($eval['reason']));
        }
        return $errors;
    }

    public function check_comment($commentdata) {
        if (is_admin() || current_user_can('moderate_comments')) {
            return $commentdata;
        }
        $email = $commentdata['comment_author_email'] ?? '';
        if ($email !== '') {
            $eval = $this->evaluate_email($email);
            if (!$eval['allowed']) {
                $this->log_blocked_email($email, 'Комментарий');
                wp_die(esc_html($eval['reason']), 'Доступ запрещён', ['response' => 403, 'back_link' => true]);
            }
        }
        return $commentdata;
    }

    /* ==========================================================
       AJAX-обработчики админки
    ========================================================== */

    public function ajax_save_settings() {
        $this->verify_admin_ajax();

        $mode     = !empty($_POST['sdb_mode_strict']) ? 1 : 0;
        $live     = !empty($_POST['sdb_live_check_enabled']) ? '1' : '0';
        $mx       = !empty($_POST['sdb_mx_check_enabled']) ? '1' : '0';
        $sfs      = !empty($_POST['sdb_sfs_check_enabled']) ? '1' : '0';
        $ext_en   = !empty($_POST['sdb_ext_enabled']) ? '1' : '0';
        $schedule = sanitize_key($_POST['sdb_ext_schedule'] ?? 'daily');
        if (!in_array($schedule, ['twicedaily', 'daily', 'weekly'], true)) {
            $schedule = 'daily';
        }

        $catalog  = $this->get_sources_catalog();
        $raw_srcs = isset($_POST['email_sources']) && is_array($_POST['email_sources']) ? $_POST['email_sources'] : [];
        $sources  = array_values(array_intersect(array_map('sanitize_key', $raw_srcs), array_keys($catalog)));

        update_option($this->opt_mode,         $mode);
        update_option($this->opt_live_check,   $live);
        update_option($this->opt_mx_check,     $mx);
        update_option($this->opt_sfs_check,    $sfs);
        update_option($this->opt_ext_enabled,  $ext_en);
        update_option($this->opt_ext_schedule, $schedule);
        update_option($this->opt_ext_sources,  $sources);

        $this->schedule_cron();

        if ($ext_en === '0' && file_exists($this->blocklist_file)) {
            @unlink($this->blocklist_file);
            update_option($this->opt_ext_count, 0);
        }

        wp_send_json_success([
            'message'   => 'Настройки фильтрации E-mail сохранены',
            'next_cron' => $this->get_next_cron_label(),
            'mode'      => $mode,
        ]);
    }

    public function ajax_save_list() {
        $this->verify_admin_ajax();

        $type     = ($_POST['list_type'] ?? 'black') === 'white' ? 'white' : 'black';
        $opt_name = ($type === 'white') ? $this->opt_white : $this->opt_black;
        $raw      = isset($_POST['data']) ? wp_unslash($_POST['data']) : '';

        $clean = [];
        foreach (ASB_IP_Helper::parse_lines($raw) as $line) {
            $val = strtolower(sanitize_text_field($line));
            if ($val !== '') {
                $clean[$val] = true;
            }
        }
        $list = array_keys($clean);
        update_option($opt_name, $list);

        wp_send_json_success([
            'message' => ($type === 'white' ? 'Белый список E-mail сохранён' : 'Чёрный список E-mail сохранён') . ' (' . count($list) . ' записей)',
            'count'   => count($list),
        ]);
    }

    public function ajax_update_lists() {
        $this->verify_admin_ajax();

        $single  = sanitize_key($_POST['single_source'] ?? '');
        $catalog = $this->get_sources_catalog();
        $sources = $this->get_enabled_sources();

        if (isset($_POST['sources']) && is_array($_POST['sources'])) {
            $sources = array_values(array_intersect(array_map('sanitize_key', $_POST['sources']), array_keys($catalog)));
            if ($single && isset($catalog[$single]) && !in_array($single, $sources, true)) {
                $sources[] = $single;
            }
            update_option($this->opt_ext_sources, $sources);
        }

        update_option($this->opt_ext_enabled, '1');
        $this->schedule_cron();

        $res = $this->process_external_email_update($single ?: null, $sources, true);
        if ($res === true) {
            wp_send_json_success([
                'message'      => $single
                    ? ('База «' . ($catalog[$single]['name'] ?? $single) . '» обновлена!')
                    : 'Выбранные базы E-mail доменов успешно обновлены!',
                'log_lines'    => $this->log,
                'last_update'  => get_option($this->opt_ext_updated, 'Никогда'),
                'total_count'  => (int) get_option($this->opt_ext_count, 0),
                'source_stats' => get_option($this->opt_ext_stats, []),
                'next_cron'    => $this->get_next_cron_label(),
            ]);
        }

        wp_send_json_error([
            'message'   => 'Ошибка обновления: ' . $res,
            'log_lines' => $this->log,
        ]);
    }

    public function ajax_clear_lists() {
        $this->verify_admin_ajax();

        if (file_exists($this->blocklist_file)) {
            @unlink($this->blocklist_file);
        }
        $files = glob($this->cache_dir . 'email_src_*.txt');
        if (is_array($files)) {
            foreach ($files as $f) {
                @unlink($f);
            }
        }
        update_option($this->opt_ext_count, 0);
        update_option($this->opt_ext_stats, []);
        wp_send_json_success(['message' => 'Локальный кеш внешних E-mail баз очищен']);
    }

    public function ajax_test_address() {
        $this->verify_admin_ajax();
        $email = isset($_POST['email']) ? wp_unslash($_POST['email']) : '';
        wp_send_json_success($this->evaluate_email($email));
    }

    /* ==========================================================
       Отрисовка вкладки в панели ASB (без inline <script>)
    ========================================================== */

    public function render_tab_button() {
        echo '<button type="button" class="asb-tab-btn" data-tab="tab-email-blocker"><span class="dashicons dashicons-email"></span> Фильтр E-mail</button>';
    }

    public function render_status_item() {
        $mode    = intval(get_option($this->opt_mode, 0));
        $ext_cnt = intval(get_option($this->opt_ext_count, 0));
        $label   = $mode ? 'Белый список' : ('Чёрный список' . ($ext_cnt > 0 ? " (+{$ext_cnt} дом.)" : ''));
        echo '<li><span>Фильтр E-mail и доменов</span> <span class="asb-badge asb-badge-success">' . esc_html($label) . '</span></li>';
    }

    public function render_tab_content($asb) {
        $mode       = intval(get_option($this->opt_mode, 0));
        $black_arr  = get_option($this->opt_black, []);
        $white_arr  = get_option($this->opt_white, []);
        $list_black = is_array($black_arr) ? implode("\n", $black_arr) : '';
        $list_white = is_array($white_arr) ? implode("\n", $white_arr) : '';
        $catalog    = $this->get_sources_catalog();
        $enabled    = $this->get_enabled_sources();
        $stats      = get_option($this->opt_ext_stats, []);
        if (!is_array($stats)) {
            $stats = [];
        }
        ?>
        <div id="tab-email-blocker" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Фильтрация E-mail и доменов (регистрации, комментарии, формы)</h2>
                <div class="asb-btn-group">
                    <span class="asb-badge asb-badge-info">Внешняя база: <strong id="asb-email-ext-count"><?php echo (int) get_option($this->opt_ext_count, 0); ?></strong> доменов</span>
                    <span class="asb-badge asb-badge-muted">Обновлено: <strong id="asb-email-ext-updated"><?php echo esc_html(get_option($this->opt_ext_updated, 'Никогда')); ?></strong></span>
                </div>
            </div>

            <div class="asb-card">
                <h3><span class="dashicons dashicons-search"></span> Проверить E-mail по текущим правилам</h3>
                <div class="asb-btn-group">
                    <input type="email" id="asb-email-test-input" class="asb-input regular-text" placeholder="например, test@10minutemail.com">
                    <button type="button" id="asb-email-test-btn" class="asb-btn asb-btn-primary">Проверить</button>
                    <span id="asb-email-test-result" style="font-size:13px;font-weight:600;"></span>
                </div>
            </div>

            <form method="post" id="asb-email-settings-form">
                <div class="asb-card">
                    <h3>Режим работы и дополнительные проверки</h3>
                    <div id="asb-email-mode-banner" class="asb-alert <?php echo $mode ? 'asb-alert-warning' : 'asb-alert-info'; ?>">
                        <span id="asb-mode-desc-black" style="<?php echo $mode ? 'display:none;' : ''; ?>">
                            Активен режим <strong>Чёрного списка</strong>: блокируются указанные вручную домены/адреса и выбранные внешние базы одноразовых почт. Адреса из Белого списка считаются исключениями.
                        </span>
                        <span id="asb-mode-desc-white" style="<?php echo $mode ? '' : 'display:none;'; ?>">
                            Активен строгий режим <strong>Белого списка</strong>: разрешены ТОЛЬКО домены и адреса, добавленные в Белый список. Все остальные блокируются.
                        </span>
                    </div>

                    <table class="asb-form-table">
                        <tr>
                            <th>Строгий режим «Белого списка»:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="sdb_mode_strict" name="sdb_mode_strict" value="1" <?php checked($mode, 1); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Live-проверка Email на формах (AJAX):</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="sdb_live_check_enabled" name="sdb_live_check_enabled" value="1" <?php checked(get_option($this->opt_live_check, '1'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Мгновенная подсветка и блокировка кнопки отправки при вводе запрещённого E-mail</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Проверка DNS MX-записи домена:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="sdb_mx_check_enabled" name="sdb_mx_check_enabled" value="1" <?php checked(get_option($this->opt_mx_check, '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Отсеивает вымышленные и несуществующие почтовые домены (кеш 24ч)</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Проверка E-mail в StopForumSpam API:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="sdb_sfs_check_enabled" name="sdb_sfs_check_enabled" value="1" <?php checked(get_option($this->opt_sfs_check, '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Проверяет конкретный адрес по MD5-хешу (не передаёт сам E-mail, кеш 24ч)</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Внешние базы одноразовых/спам доменов:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="sdb_ext_enabled" name="sdb_ext_enabled" value="1" <?php checked(get_option($this->opt_ext_enabled, '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">CRON хук: <code>asb_email_lists_update_event</code> (след.: <strong id="asb-email-next-cron"><?php echo esc_html($this->get_next_cron_label()); ?></strong>)</span>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="sdb_ext_schedule">Частота автообновления баз:</label></th>
                            <td>
                                <select id="sdb_ext_schedule" name="sdb_ext_schedule" class="asb-select">
                                    <option value="daily" <?php selected(get_option($this->opt_ext_schedule, 'daily'), 'daily'); ?>>Ежедневно (рекомендуется)</option>
                                    <option value="twicedaily" <?php selected(get_option($this->opt_ext_schedule, 'daily'), 'twicedaily'); ?>>Дважды в день</option>
                                    <option value="weekly" <?php selected(get_option($this->opt_ext_schedule, 'daily'), 'weekly'); ?>>Раз в неделю</option>
                                </select>
                            </td>
                        </tr>
                    </table>
                </div>

                <div class="asb-card">
                    <div class="asb-tab-header" style="margin-bottom:10px;">
                        <h3 style="margin:0;">Внешние чёрные списки E-mail доменов (<?php echo count($catalog); ?> баз)</h3>
                        <div class="asb-btn-group">
                            <button type="button" id="asb-email-src-all" class="asb-btn asb-btn-sm">Выбрать все</button>
                            <button type="button" id="asb-email-src-rec" class="asb-btn asb-btn-sm asb-btn-whitelist">Рекомендуемые</button>
                            <button type="button" id="asb-email-src-none" class="asb-btn asb-btn-sm">Снять все</button>
                        </div>
                    </div>

                    <div class="asb-sources-grid">
                        <?php foreach ($catalog as $skey => $smeta) :
                            $checked = in_array($skey, $enabled, true);
                            $st      = $stats[$skey] ?? ['count' => 0, 'updated' => 'Никогда'];
                        ?>
                            <div class="asb-source-card <?php echo $checked ? 'selected' : ''; ?>" data-email-source="<?php echo esc_attr($skey); ?>">
                                <div class="asb-source-top">
                                    <input type="checkbox"
                                           class="asb-email-source-cb"
                                           name="email_sources[]"
                                           value="<?php echo esc_attr($skey); ?>"
                                           data-recommended="<?php echo $smeta['recommended'] ? '1' : '0'; ?>"
                                           <?php checked($checked); ?>>
                                    <div>
                                        <div class="asb-source-title">
                                            <?php echo esc_html($smeta['name']); ?>
                                            <span class="asb-badge asb-badge-muted"><?php echo esc_html($smeta['badge']); ?></span>
                                        </div>
                                        <p class="asb-source-desc"><?php echo esc_html($smeta['description']); ?></p>
                                    </div>
                                </div>
                                <div class="asb-source-footer">
                                    <span><strong class="asb-email-src-count"><?php echo (int) ($st['count'] ?? 0); ?> дом.</strong> &middot; <span class="asb-email-src-updated"><?php echo esc_html($st['updated'] ?? 'Никогда'); ?></span></span>
                                    <button type="button" class="asb-btn asb-btn-sm asb-email-update-single" data-source="<?php echo esc_attr($skey); ?>">Обновить</button>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>

                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить настройки E-mail</button>
                        <button type="button" id="asb-email-update-all-btn" class="asb-btn asb-btn-success"><span class="dashicons dashicons-update"></span> Обновить выбранные базы сейчас</button>
                        <button type="button" id="asb-email-clear-ext-btn" class="asb-btn asb-btn-danger">Очистить внешнюю базу</button>
                    </div>
                </div>
            </form>

            <div id="asb-email-log-box" class="asb-operation-log" style="display:none;"></div>

            <div class="asb-card-grid-2">
                <div class="asb-card">
                    <h3><span class="dashicons dashicons-no-alt"></span> Ручной Чёрный список доменов / E-mail</h3>
                    <p class="description" style="margin-bottom:8px;">По одной записи на строку: <code>@spam.com</code>, <code>spam.com</code> или <code>bot@example.org</code>.</p>
                    <textarea id="asb-email-area-black" rows="10" class="simple-textarea" placeholder="@spam.com&#10;baduser@example.com"><?php echo esc_textarea($list_black); ?></textarea>
                    <div class="asb-btn-group" style="margin-top:12px;">
                        <button type="button" class="asb-btn asb-btn-primary asb-email-save-list-btn" data-type="black"><span class="dashicons dashicons-saved"></span> Сохранить чёрный список</button>
                    </div>
                </div>

                <div class="asb-card">
                    <h3><span class="dashicons dashicons-yes"></span> Ручной Белый список доменов / E-mail</h3>
                    <p class="description" style="margin-bottom:8px;">Доверенные домены (<code>@gmail.com</code>) или адреса — никогда не блокируются.</p>
                    <textarea id="asb-email-area-white" rows="10" class="simple-textarea" placeholder="@gmail.com&#10;@yandex.ru"><?php echo esc_textarea($list_white); ?></textarea>
                    <div class="asb-btn-group" style="margin-top:12px;">
                        <button type="button" class="asb-btn asb-btn-success asb-email-save-list-btn" data-type="white"><span class="dashicons dashicons-saved"></span> Сохранить белый список</button>
                        <button type="button" id="asb-email-load-popular" class="asb-btn">Загрузить популярные (Gmail, Yandex, Mail...)</button>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }
}

new ASB_Module_Email_Blocker();
