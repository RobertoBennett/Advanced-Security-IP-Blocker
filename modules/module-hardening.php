<?php
/**
 * ASB Module: Расширенная безопасность, Политика паролей, REST API, User Enumeration, WAF,
 * Актуализация HTTP-заголовков (Expires / Last-Modified) и Импорт/Экспорт настроек.
 *
 * Все защитные функции модуля по умолчанию выключены ('0' / 'default' / 'permanent'),
 * чтобы активация или обновление плагина не изменяли поведение существующего сайта
 * до явной настройки администратором.
 */

defined('ABSPATH') || exit;

class ASB_Module_Hardening {

    /** @var string Версия инициализации дефолтных опций модуля */
    private $opt_init_ver = 'asbh_module_init_ver';

    /** @var string Ключ журнала срабатываний WAF */
    private $opt_waf_log = 'asbh_waf_log';

    /** @var string Мета-ключ истории хешей паролей пользователя */
    private $meta_pwd_history = '_asbh_password_history';

    /** @var string Мета-ключ времени последней смены пароля */
    private $meta_pwd_changed = '_asbh_password_changed_at';

    /** @var int Максимальное количество записей в журнале WAF */
    const MAX_WAF_LOG = 200;

    /** @var array Слабые/популярные пароли (проверяются в нижнем регистре) */
    private static $common_passwords = [
        '123456', '12345678', '123456789', '1234567890', 'password', 'password1',
        'password123', 'qwerty', 'qwerty123', 'qwertyuiop', 'admin', 'admin123',
        'administrator', 'root', 'welcome', 'letmein', 'iloveyou', 'monkey',
        'dragon', 'football', 'baseball', 'abc123', '111111', '000000',
        '654321', 'passw0rd', 'p@ssw0rd', 'wordpress', 'wpadmin', 'test1234',
        'zaq12wsx', 'qazwsx', '1q2w3e4r', 'йцукен', 'пароль', 'админ',
    ];

    public function __construct() {
        add_action('admin_init',            [$this, 'init_defaults']);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_scripts']);

        // Встраивание отдельной вкладки и индикаторов в панель ASB
        add_action('asb_render_tab_buttons',  [$this, 'render_tab_button'], 30);
        add_action('asb_render_tab_contents', [$this, 'render_tab_content'], 30, 1);
        add_action('asb_render_status_items', [$this, 'render_status_item'], 30);
        add_action('asb_uninstall',           [self::class, 'cleanup_on_uninstall']);

        // AJAX-обработчики вкладки (требуют manage_options + asb_ajax_nonce)
        add_action('wp_ajax_asb_hardening_save_settings',   [$this, 'ajax_save_settings']);
        add_action('wp_ajax_asb_hardening_export_settings', [$this, 'ajax_export_settings']);
        add_action('wp_ajax_asb_hardening_import_settings', [$this, 'ajax_import_settings']);
        add_action('wp_ajax_asb_hardening_get_waf_log',     [$this, 'ajax_get_waf_log']);
        add_action('wp_ajax_asb_hardening_clear_waf_log',   [$this, 'ajax_clear_waf_log']);
        add_action('wp_ajax_asb_hardening_test_waf_rule',   [$this, 'ajax_test_waf_rule']);

        // Инициализация активных защит (при выключенных опциях хуки не создают нагрузки)
        $this->register_runtime_protections();
    }

    /**
     * Список всех опций модуля с безопасными значениями по умолчанию (все защиты выключены).
     *
     * @return array<string, mixed>
     */
    public static function get_default_options() {
        return [
            // 1. Политика сложности паролей
            'asbh_pwd_strength_enabled'   => '0',
            'asbh_pwd_min_length'         => '12',
            'asbh_pwd_req_upper'          => '1',
            'asbh_pwd_req_lower'          => '1',
            'asbh_pwd_req_digit'          => '1',
            'asbh_pwd_req_special'        => '1',
            'asbh_pwd_forbid_common'      => '1',

            // 2. Память (история) паролей
            'asbh_pwd_history_enabled'    => '0',
            'asbh_pwd_history_depth'      => '5',

            // 3. Срок действия пароля (permanent | timed)
            'asbh_pwd_expiry_mode'        => 'permanent',
            'asbh_pwd_expiry_days'        => '90',
            'asbh_pwd_expiry_roles'       => ['administrator', 'editor'],

            // 4. REST API и уязвимые функции WordPress
            'asbh_rest_api_mode'          => 'default',
            'asbh_rest_whitelist'         => '',
            'asbh_rest_remove_link'       => '0',
            'asbh_disable_xmlrpc'         => '0',
            'asbh_hide_wp_version'        => '0',
            'asbh_remove_head_bloat'      => '0',
            'asbh_disable_file_editor'    => '0',
            'asbh_disable_pingbacks'      => '0',
            'asbh_security_headers'       => '0',

            // 5. Защита от User Enumeration
            'asbh_user_enum_enabled'      => '0',
            'asbh_user_enum_action'       => '403',
            'asbh_user_enum_block_archives' => '0',
            'asbh_user_enum_generic_login'=> '1',

            // 6. Актуализация HTTP-заголовков Expires и Last-Modified
            'asbh_headers_fresh_enabled'  => '0',
            'asbh_headers_expires_ttl'    => '3600',
            'asbh_headers_last_mod_mode'  => 'post_or_now',
            'asbh_headers_support_304'    => '0',

            // 7. Настройки WAF
            'asbh_waf_enabled'            => '0',
            'asbh_waf_mode'               => 'block',
            'asbh_waf_rule_sqli'          => '1',
            'asbh_waf_rule_xss'           => '1',
            'asbh_waf_rule_lfi'           => '1',
            'asbh_waf_rule_rce'           => '1',
            'asbh_waf_rule_query'         => '1',
            'asbh_waf_rule_proto'         => '1',
            'asbh_waf_whitelist_paths'    => "/wp-admin/\n/wp-login.php\n/wp-cron.php",
            'asbh_waf_custom_rules'       => '',
        ];
    }

    /**
     * Каталог основных правил WAF для выноски, модального справочника и движка фильтрации.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function get_waf_rules_catalog() {
        return [
            'sqli' => [
                'id'          => 'WAF-SQLI-01',
                'option'      => 'asbh_waf_rule_sqli',
                'severity'    => 'Критический',
                'targets'     => 'URI, Query String, User-Agent, POST',
                'title'       => 'SQL-инъекции (SQLi)',
                'description' => 'Блокирует попытки внедрения SQL-операторов через параметры URL, заголовки и формы для кражи или изменения базы данных.',
                'signatures'  => 'UNION SELECT, INFORMATION_SCHEMA, SLEEP(), BENCHMARK(), LOAD_FILE(), INTO OUTFILE, булевы инъекции OR 1=1',
                'patterns'    => [
                    '/\bunion\s+(?:all\s+)?select\b/i',
                    '/\binformation_schema\b/i',
                    '/\b(?:sleep|benchmark)\s*\(\s*\d+/i',
                    '/\b(?:load_file|into\s+(?:out|dump)file)\b/i',
                    '/(?:\'|"|%27|%22)\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|\'[^\']*\'=\'[^\']*\')/i',
                ],
                'details'     => [
                    [
                        'code'        => 'WAF-SQLI-01.1',
                        'signature'   => 'UNION [ALL] SELECT',
                        'explanation' => 'Объединение SQL-запроса для выгрузки данных из других таблиц (например, хешей паролей wp_users).',
                    ],
                    [
                        'code'        => 'WAF-SQLI-01.2',
                        'signature'   => 'INFORMATION_SCHEMA',
                        'explanation' => 'Попытка перечислить имена таблиц и столбцов базы данных MySQL/MariaDB.',
                    ],
                    [
                        'code'        => 'WAF-SQLI-01.3',
                        'signature'   => 'SLEEP(n) / BENCHMARK(n, ...)',
                        'explanation' => 'Слепые SQL-инъекции по времени отклика (Time-based Blind SQLi) и перегрузка БД.',
                    ],
                    [
                        'code'        => 'WAF-SQLI-01.4',
                        'signature'   => 'LOAD_FILE() / INTO OUTFILE / INTO DUMPFILE',
                        'explanation' => 'Чтение системных файлов через СУБД или запись веб-шелла на диск сервера.',
                    ],
                    [
                        'code'        => 'WAF-SQLI-01.5',
                        'signature'   => "' OR 1=1 / \" AND 'a'='a'",
                        'explanation' => 'Булевы инъекции для обхода проверок условий WHERE и авторизации.',
                    ],
                ],
            ],
            'xss' => [
                'id'          => 'WAF-XSS-01',
                'option'      => 'asbh_waf_rule_xss',
                'severity'    => 'Высокий',
                'targets'     => 'URI, Query String, User-Agent, POST',
                'title'       => 'Межсайтовый скриптинг (XSS)',
                'description' => 'Обнаруживает внедрение исполняемого JavaScript и HTML-обработчиков событий для кражи cookie и сессий администратора.',
                'signatures'  => '<script>, javascript:, onerror=, onload=, onclick=, document.cookie, String.fromCharCode',
                'patterns'    => [
                    '/<\s*script\b/i',
                    '/\b(?:javascript|vbscript)\s*:/i',
                    '/\bon(?:error|load|mouseover|focus|click|submit)\s*=/i',
                    '/\bdocument\.(?:cookie|write|location)\b/i',
                    '/\bString\.fromCharCode\s*\(/i',
                ],
                'details'     => [
                    [
                        'code'        => 'WAF-XSS-01.1',
                        'signature'   => '<script ...>',
                        'explanation' => 'Прямое внедрение тега сценария в параметры запроса или поля формы.',
                    ],
                    [
                        'code'        => 'WAF-XSS-01.2',
                        'signature'   => 'javascript: / vbscript:',
                        'explanation' => 'Псевдопротоколы в ссылках и атрибутах для запуска произвольного кода в браузере.',
                    ],
                    [
                        'code'        => 'WAF-XSS-01.3',
                        'signature'   => 'onerror= / onload= / onclick= / onfocus= / onsubmit=',
                        'explanation' => 'Внедрение DOM-обработчиков событий без использования тега <script>.',
                    ],
                    [
                        'code'        => 'WAF-XSS-01.4',
                        'signature'   => 'document.cookie / document.write / document.location',
                        'explanation' => 'Типовые полезные нагрузки XSS для кражи cookie или скрытого редиректа.',
                    ],
                    [
                        'code'        => 'WAF-XSS-01.5',
                        'signature'   => 'String.fromCharCode(...)',
                        'explanation' => 'Обфускация вредоносного JavaScript-кода через числовые коды символов.',
                    ],
                ],
            ],
            'lfi' => [
                'id'          => 'WAF-LFI-01',
                'option'      => 'asbh_waf_rule_lfi',
                'severity'    => 'Критический',
                'targets'     => 'URI, Query String, User-Agent, POST',
                'title'       => 'Обход каталогов и LFI',
                'description' => 'Предотвращает чтение системных, служебных и конфигурационных файлов сервера через уязвимые параметры.',
                'signatures'  => '../, ..\\, /etc/passwd, /proc/self, wp-config.php, php://filter, php://input',
                'patterns'    => [
                    '/(?:\.\.\/|\.\.\\\\|%2e%2e%2f|%2e%2e%5c){2,}/i',
                    '/\/etc\/(?:passwd|shadow|hosts)\b/i',
                    '/\/proc\/self\/(?:environ|cmdline)\b/i',
                    '/\bwp-config\.php\b/i',
                    '/\b(?:php|expect|phar|zip):\/\/(?:filter|input|memory|temp)/i',
                ],
                'details'     => [
                    [
                        'code'        => 'WAF-LFI-01.1',
                        'signature'   => '../../ / ..\\..\\ / %2e%2e%2f',
                        'explanation' => 'Многоуровневый выход за пределы корневой директории сайта (Path Traversal).',
                    ],
                    [
                        'code'        => 'WAF-LFI-01.2',
                        'signature'   => '/etc/passwd, /etc/shadow, /etc/hosts',
                        'explanation' => 'Попытка прочитать системные файлы Linux со списком пользователей сервера.',
                    ],
                    [
                        'code'        => 'WAF-LFI-01.3',
                        'signature'   => '/proc/self/environ, /proc/self/cmdline',
                        'explanation' => 'Чтение переменных окружения процесса или отравление окружения для LFI-to-RCE.',
                    ],
                    [
                        'code'        => 'WAF-LFI-01.4',
                        'signature'   => 'wp-config.php',
                        'explanation' => 'Попытка скачать или подключить главный файл конфигурации WordPress с паролем БД.',
                    ],
                    [
                        'code'        => 'WAF-LFI-01.5',
                        'signature'   => 'php://filter, php://input, phar://, expect://',
                        'explanation' => 'Использование PHP-обёрток потоков для чтения исходного кода в base64 или выполнения кода.',
                    ],
                ],
            ],
            'rce' => [
                'id'          => 'WAF-RCE-01',
                'option'      => 'asbh_waf_rule_rce',
                'severity'    => 'Критический',
                'targets'     => 'URI, Query String, User-Agent, POST',
                'title'       => 'Выполнение кода (RCE / Log4Shell)',
                'description' => 'Фильтрует попытки удалённого запуска системных команд, обфусцированного PHP-кода и инъекций JNDI.',
                'signatures'  => 'shell_exec(), passthru(), proc_open(), eval(base64_decode(...)), ${jndi:}',
                'patterns'    => [
                    '/\b(?:shell_exec|passthru|proc_open|popen|pcntl_exec)\s*\(/i',
                    '/\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13|\$_)/i',
                    '/\$\{\s*jndi\s*:/i',
                ],
                'details'     => [
                    [
                        'code'        => 'WAF-RCE-01.1',
                        'signature'   => 'shell_exec(), passthru(), proc_open(), popen(), pcntl_exec()',
                        'explanation' => 'Передача вызовов функций PHP для запуска команд операционной системы.',
                    ],
                    [
                        'code'        => 'WAF-RCE-01.2',
                        'signature'   => 'eval(base64_decode(...)) / assert($_...)',
                        'explanation' => 'Характерная сигнатура веб-шеллов и обфусцированного исполнения PHP-кода.',
                    ],
                    [
                        'code'        => 'WAF-RCE-01.3',
                        'signature'   => '${jndi:...}',
                        'explanation' => 'Атака Log4Shell (CVE-2021-44228) через User-Agent, URL или поля форм.',
                    ],
                ],
            ],
            'query' => [
                'id'          => 'WAF-QRY-01',
                'option'      => 'asbh_waf_rule_query',
                'severity'    => 'Высокий',
                'targets'     => 'URI, Query String, User-Agent, POST',
                'title'       => 'Опасные параметры и инъекции заголовков',
                'description' => 'Блокирует попытки подмены суперглобальных массивов PHP, инъекции null-байтов и разрыва HTTP-заголовков.',
                'signatures'  => 'GLOBALS[, _REQUEST[, mosConfig_, null-byte (%00), CRLF (%0d%0a)',
                'patterns'    => [
                    '/\b(?:GLOBALS|_REQUEST|_SERVER|_SESSION|_COOKIE)\s*(?:\[|%5b)/i',
                    '/\bmosConfig_[a-zA-Z0-9_]+/i',
                    '/(?:%00|\x00)/',
                    '/(?:%0d%0a|%0a%0d)/i',
                ],
                'details'     => [
                    [
                        'code'        => 'WAF-QRY-01.1',
                        'signature'   => 'GLOBALS[, _REQUEST[, _SERVER[, _SESSION[, _COOKIE[',
                        'explanation' => 'Попытка перезаписи суперглобальных переменных PHP в устаревших скриптах и плагинах.',
                    ],
                    [
                        'code'        => 'WAF-QRY-01.2',
                        'signature'   => 'mosConfig_*',
                        'explanation' => 'Массовые автосканеры уязвимостей CMS (эксплойты подмены конфигурации).',
                    ],
                    [
                        'code'        => 'WAF-QRY-01.3',
                        'signature'   => '%00 / \\x00 (Null Byte)',
                        'explanation' => 'Обрезка имени файла нулевым байтом для обхода проверки расширений.',
                    ],
                    [
                        'code'        => 'WAF-QRY-01.4',
                        'signature'   => '%0d%0a / %0a%0d (CRLF Injection)',
                        'explanation' => 'Внедрение переносов строки для подмены HTTP-заголовков ответа (HTTP Response Splitting).',
                    ],
                ],
            ],
            'proto' => [
                'id'          => 'WAF-PROTO-01',
                'option'      => 'asbh_waf_rule_proto',
                'severity'    => 'Средний',
                'targets'     => 'HTTP-метод, длина REQUEST_URI',
                'title'       => 'Протокольные аномалии HTTP',
                'description' => 'Отклоняет устаревшие диагностические методы HTTP и аномально длинные URL, применяемые для атак и обхода фильтров.',
                'signatures'  => 'Методы TRACE, TRACK, DEBUG; длина REQUEST_URI > 2048 байт',
                'patterns'    => [],
                'details'     => [
                    [
                        'code'        => 'WAF-PROTO-01.1',
                        'signature'   => 'HTTP-методы TRACE, TRACK, DEBUG',
                        'explanation' => 'Защита от атак Cross-Site Tracing (XST) и утечки заголовков авторизации.',
                    ],
                    [
                        'code'        => 'WAF-PROTO-01.2',
                        'signature'   => 'strlen(REQUEST_URI) > 2048 байт',
                        'explanation' => 'Отсекает переполнение буферов, DoS-сканеры и сверхдлинные цепочки инъекций в URL.',
                    ],
                ],
            ],
        ];
    }

    public function init_defaults() {
        $ver = (defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1') . '-hardening-2';
        if (get_option($this->opt_init_ver) === $ver) {
            return;
        }

        foreach (self::get_default_options() as $key => $val) {
            if (get_option($key) === false) {
                add_option($key, $val);
            }
        }
        update_option($this->opt_init_ver, $ver);
    }

    public function enqueue_admin_scripts($hook) {
        if ($hook !== 'settings_page_advanced-security-blocker') {
            return;
        }
        $ver = defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1';
        wp_enqueue_script(
            'asb-module-hardening-js',
            ASB_PLUGIN_URL . 'js/asb-module-hardening.js',
            ['jquery', 'asb-admin-js'],
            $ver,
            true
        );
    }

    /**
     * Подключает только те защитные хуки, которые реально включены администратором.
     */
    private function register_runtime_protections() {
        // 1. Политика сложности и история паролей
        $strength_on = get_option('asbh_pwd_strength_enabled', '0') === '1';
        $history_on  = get_option('asbh_pwd_history_enabled', '0') === '1';
        $expiry_mode = (string) get_option('asbh_pwd_expiry_mode', 'permanent');

        if ($strength_on || $history_on) {
            add_action('user_profile_update_errors', [$this, 'validate_profile_password'], 10, 3);
            add_action('validate_password_reset',    [$this, 'validate_reset_password'], 10, 2);
            add_filter('registration_errors',        [$this, 'validate_registration_password'], 10, 3);
        }

        if ($history_on || $expiry_mode === 'timed') {
            add_action('user_register',        [$this, 'record_password_on_register'], 10, 1);
            add_action('profile_update',       [$this, 'record_password_on_profile_update'], 10, 2);
            add_action('after_password_reset', [$this, 'record_password_on_reset'], 10, 2);
            add_action('wp_set_password',      [$this, 'record_password_on_set'], 10, 2);
        }

        if ($expiry_mode === 'timed') {
            add_action('admin_init',        [$this, 'enforce_password_expiration_admin'], 5);
            add_action('template_redirect', [$this, 'enforce_password_expiration_front'], 5);
            add_action('admin_notices',     [$this, 'render_password_expiry_notice']);
        }

        // 2. REST API: ограничение доступа и удаление ссылок
        $rest_mode = (string) get_option('asbh_rest_api_mode', 'default');
        if ($rest_mode !== 'default') {
            add_filter('rest_authentication_errors', [$this, 'filter_rest_authentication'], 99);
        }

        if (get_option('asbh_rest_remove_link', '0') === '1') {
            remove_action('template_redirect', 'rest_output_link_header', 11);
            remove_action('wp_head', 'rest_output_link_wp_head', 10);
            remove_action('wp_head', 'wp_oembed_add_discovery_links', 10);
            add_filter('wp_headers', [$this, 'strip_rest_link_header'], 99);
        }

        // 3. Отключение уязвимых функций WordPress (все по умолчанию выключены)
        if (get_option('asbh_disable_xmlrpc', '0') === '1') {
            add_filter('xmlrpc_enabled', '__return_false');
            add_filter('wp_headers', [$this, 'strip_pingback_header'], 99);
            if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
                status_header(403);
                header('Content-Type: text/plain; charset=utf-8');
                exit('XML-RPC disabled.');
            }
        }

        if (get_option('asbh_hide_wp_version', '0') === '1') {
            remove_action('wp_head', 'wp_generator');
            add_filter('the_generator', '__return_empty_string');
            add_filter('style_loader_src',  [$this, 'strip_wp_version_query'], 9999);
            add_filter('script_loader_src', [$this, 'strip_wp_version_query'], 9999);
        }

        if (get_option('asbh_remove_head_bloat', '0') === '1') {
            remove_action('wp_head', 'rsd_link');
            remove_action('wp_head', 'wlwmanifest_link');
            remove_action('wp_head', 'wp_shortlink_wp_head', 10);
            remove_action('template_redirect', 'wp_shortlink_header', 11);
            remove_action('wp_head', 'adjacent_posts_rel_link_wp_head', 10);
            remove_action('wp_head', 'print_emoji_detection_script', 7);
            remove_action('wp_print_styles', 'print_emoji_styles');
            remove_action('admin_print_scripts', 'print_emoji_detection_script');
            remove_action('admin_print_styles', 'print_emoji_styles');
        }

        if (get_option('asbh_disable_file_editor', '0') === '1') {
            add_filter('map_meta_cap', [$this, 'block_file_editor_caps'], 10, 2);
        }

        if (get_option('asbh_disable_pingbacks', '0') === '1') {
            add_filter('xmlrpc_methods', [$this, 'remove_pingback_xmlrpc_methods']);
            add_filter('wp_headers', [$this, 'strip_pingback_header'], 99);
            add_action('pre_ping', [$this, 'disable_self_pingbacks']);
        }

        if (get_option('asbh_security_headers', '0') === '1') {
            add_action('send_headers', [$this, 'send_security_headers'], 20);
        }

        // 4. Защита User Enumeration
        if (get_option('asbh_user_enum_enabled', '0') === '1') {
            add_action('template_redirect',       [$this, 'block_author_enumeration'], 1);
            add_filter('rest_endpoints',          [$this, 'restrict_rest_users_endpoints'], 99);
            add_filter('wp_sitemaps_add_provider',[$this, 'remove_users_sitemap_provider'], 10, 2);
            add_filter('oembed_response_data',    [$this, 'strip_oembed_author_data'], 10, 1);
            if (get_option('asbh_user_enum_generic_login', '1') === '1') {
                add_filter('login_errors', [$this, 'mask_login_error_message']);
            }
        }

        // 5. Актуализация дат Expires и Last-Modified
        if (get_option('asbh_headers_fresh_enabled', '0') === '1') {
            add_filter('wp_headers',   [$this, 'filter_fresh_cache_headers'], 99);
            add_action('send_headers', [$this, 'emit_fresh_cache_headers'], 99);
        }

        // 6. WAF
        if (get_option('asbh_waf_enabled', '0') === '1') {
            add_action('init', [$this, 'run_waf_inspection'], 1);
        }
    }

    /* ==========================================================
       1. Политика сложности паролей, история и срок действия
    ========================================================== */

    /**
     * Проверяет пароль по правилам сложности и возвращает массив текстов ошибок.
     *
     * @param string   $password
     * @param string   $username
     * @param string   $email
     * @return string[]
     */
    public function evaluate_password_strength($password, $username = '', $email = '') {
        $errors = [];
        if (get_option('asbh_pwd_strength_enabled', '0') !== '1') {
            return $errors;
        }

        $min_len = max(8, min(64, intval(get_option('asbh_pwd_min_length', 12))));
        $len     = function_exists('mb_strlen') ? mb_strlen($password, 'UTF-8') : strlen($password);

        if ($len < $min_len) {
            $errors[] = sprintf('Пароль должен содержать не менее %d символов.', $min_len);
        }
        if (get_option('asbh_pwd_req_upper', '1') === '1' && !preg_match('/\p{Lu}/u', $password)) {
            $errors[] = 'Пароль должен содержать хотя бы одну заглавную букву.';
        }
        if (get_option('asbh_pwd_req_lower', '1') === '1' && !preg_match('/\p{Ll}/u', $password)) {
            $errors[] = 'Пароль должен содержать хотя бы одну строчную букву.';
        }
        if (get_option('asbh_pwd_req_digit', '1') === '1' && !preg_match('/\d/', $password)) {
            $errors[] = 'Пароль должен содержать хотя бы одну цифру.';
        }
        if (get_option('asbh_pwd_req_special', '1') === '1' && !preg_match('/[^\p{L}\p{N}\s]/u', $password)) {
            $errors[] = 'Пароль должен содержать хотя бы один спецсимвол (например, !@#$%^&*).';
        }

        if (get_option('asbh_pwd_forbid_common', '1') === '1') {
            $lower = function_exists('mb_strtolower') ? mb_strtolower($password, 'UTF-8') : strtolower($password);
            if (in_array($lower, self::$common_passwords, true)) {
                $errors[] = 'Этот пароль входит в список распространённых слабых паролей.';
            }

            $user_lower = function_exists('mb_strtolower') ? mb_strtolower(trim((string) $username), 'UTF-8') : strtolower(trim((string) $username));
            if ($user_lower !== '' && strlen($user_lower) >= 3 && strpos($lower, $user_lower) !== false) {
                $errors[] = 'Пароль не должен содержать имя пользователя.';
            }

            $email_local = '';
            if (is_string($email) && strpos($email, '@') !== false) {
                $parts       = explode('@', $email);
                $email_local = strtolower(trim($parts[0]));
            }
            if ($email_local !== '' && strlen($email_local) >= 3 && strpos($lower, $email_local) !== false) {
                $errors[] = 'Пароль не должен содержать часть вашего email.';
            }
        }

        return $errors;
    }

    /**
     * Проверяет, использовался ли данный пароль пользователем ранее (по солёным хешам).
     */
    public function is_password_in_history($user_id, $plain_password) {
        if (get_option('asbh_pwd_history_enabled', '0') !== '1' || $user_id <= 0) {
            return false;
        }

        $depth = max(1, min(20, intval(get_option('asbh_pwd_history_depth', 5))));
        $user  = get_userdata($user_id);

        // Проверяем текущий активный хеш пользователя
        if ($user && !empty($user->user_pass) && wp_check_password($plain_password, $user->user_pass, $user_id)) {
            return true;
        }

        $history = get_user_meta($user_id, $this->meta_pwd_history, true);
        if (!is_array($history) || empty($history)) {
            return false;
        }

        $recent = array_slice($history, -$depth);
        foreach ($recent as $stored_hash) {
            if (is_string($stored_hash) && $stored_hash !== '' && wp_check_password($plain_password, $stored_hash, $user_id)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Сохраняет хеш нового пароля в историю пользователя и обновляет дату смены.
     */
    private function push_password_hash($user_id, $plain_password) {
        $user_id = intval($user_id);
        if ($user_id <= 0 || !is_string($plain_password) || $plain_password === '') {
            return;
        }

        update_user_meta($user_id, $this->meta_pwd_changed, time());

        if (get_option('asbh_pwd_history_enabled', '0') !== '1') {
            return;
        }

        $depth   = max(1, min(20, intval(get_option('asbh_pwd_history_depth', 5))));
        $history = get_user_meta($user_id, $this->meta_pwd_history, true);
        if (!is_array($history)) {
            $history = [];
        }

        // Избегаем дублирования записи при повторных хуках за один запрос
        $last = end($history);
        if (is_string($last) && $last !== '' && wp_check_password($plain_password, $last, $user_id)) {
            return;
        }

        $history[] = wp_hash_password($plain_password);
        if (count($history) > $depth) {
            $history = array_slice($history, -$depth);
        }
        update_user_meta($user_id, $this->meta_pwd_history, array_values($history));
    }

    public function validate_profile_password($errors, $update, $user) {
        $pass1 = isset($_POST['pass1']) ? (string) wp_unslash($_POST['pass1']) : '';
        if ($pass1 === '') {
            return;
        }

        $username = isset($user->user_login) ? (string) $user->user_login : '';
        $email    = isset($user->user_email) ? (string) $user->user_email : '';
        foreach ($this->evaluate_password_strength($pass1, $username, $email) as $msg) {
            $errors->add('asbh_weak_password', $msg);
        }

        $uid = isset($user->ID) ? intval($user->ID) : 0;
        if ($update && $uid > 0 && $this->is_password_in_history($uid, $pass1)) {
            $depth = max(1, min(20, intval(get_option('asbh_pwd_history_depth', 5))));
            $errors->add(
                'asbh_password_reused',
                sprintf('Этот пароль уже использовался ранее. Нельзя повторять последние %d паролей.', $depth)
            );
        }
    }

    public function validate_reset_password($errors, $user) {
        $pass1 = isset($_POST['pass1']) ? (string) wp_unslash($_POST['pass1']) : '';
        if ($pass1 === '' || !($user instanceof WP_User)) {
            return;
        }

        foreach ($this->evaluate_password_strength($pass1, $user->user_login, $user->user_email) as $msg) {
            $errors->add('asbh_weak_password', $msg);
        }

        if ($this->is_password_in_history($user->ID, $pass1)) {
            $depth = max(1, min(20, intval(get_option('asbh_pwd_history_depth', 5))));
            $errors->add(
                'asbh_password_reused',
                sprintf('Этот пароль уже использовался ранее. Нельзя повторять последние %d паролей.', $depth)
            );
        }
    }

    public function validate_registration_password($errors, $sanitized_user_login, $user_email) {
        $pass = '';
        if (isset($_POST['pass1'])) {
            $pass = (string) wp_unslash($_POST['pass1']);
        } elseif (isset($_POST['user_pass'])) {
            $pass = (string) wp_unslash($_POST['user_pass']);
        }
        if ($pass === '') {
            return $errors;
        }

        foreach ($this->evaluate_password_strength($pass, (string) $sanitized_user_login, (string) $user_email) as $msg) {
            $errors->add('asbh_weak_password', $msg);
        }
        return $errors;
    }

    public function record_password_on_register($user_id) {
        update_user_meta($user_id, $this->meta_pwd_changed, time());
        $pass = isset($_POST['pass1']) ? (string) wp_unslash($_POST['pass1']) : '';
        if ($pass !== '') {
            $this->push_password_hash($user_id, $pass);
        }
    }

    public function record_password_on_profile_update($user_id, $old_user_data = null) {
        $pass1 = isset($_POST['pass1']) ? (string) wp_unslash($_POST['pass1']) : '';
        if ($pass1 === '') {
            return;
        }

        // Сохраняем прежний хеш пароля (если история включена недавно), чтобы нельзя было сразу вернуться к нему
        if (get_option('asbh_pwd_history_enabled', '0') === '1'
            && is_object($old_user_data)
            && !empty($old_user_data->user_pass)
            && is_string($old_user_data->user_pass)
        ) {
            $depth   = max(1, min(20, intval(get_option('asbh_pwd_history_depth', 5))));
            $history = get_user_meta($user_id, $this->meta_pwd_history, true);
            if (!is_array($history)) {
                $history = [];
            }
            if (!in_array($old_user_data->user_pass, $history, true)) {
                $history[] = $old_user_data->user_pass;
                if (count($history) > $depth) {
                    $history = array_slice($history, -$depth);
                }
                update_user_meta($user_id, $this->meta_pwd_history, array_values($history));
            }
        }

        $this->push_password_hash($user_id, $pass1);
    }

    public function record_password_on_reset($user, $new_pass) {
        if ($user instanceof WP_User && is_string($new_pass) && $new_pass !== '') {
            $this->push_password_hash($user->ID, $new_pass);
        }
    }

    public function record_password_on_set($password, $user_id) {
        if (is_string($password) && $password !== '' && intval($user_id) > 0) {
            $this->push_password_hash(intval($user_id), $password);
        }
    }

    /**
     * Проверяет, истёк ли срок действия пароля пользователя.
     */
    public function is_user_password_expired($user_id) {
        if (get_option('asbh_pwd_expiry_mode', 'permanent') !== 'timed') {
            return false;
        }

        $user = get_userdata($user_id);
        if (!$user || empty($user->roles)) {
            return false;
        }

        $target_roles = get_option('asbh_pwd_expiry_roles', ['administrator', 'editor']);
        if (!is_array($target_roles) || empty($target_roles)) {
            return false;
        }

        if (empty(array_intersect($user->roles, $target_roles))) {
            return false;
        }

        $days    = max(1, min(3650, intval(get_option('asbh_pwd_expiry_days', 90))));
        $changed = intval(get_user_meta($user_id, $this->meta_pwd_changed, true));
        if ($changed <= 0) {
            $changed = strtotime((string) $user->user_registered);
            if ($changed <= 0) {
                $changed = time();
                update_user_meta($user_id, $this->meta_pwd_changed, $changed);
            }
        }

        return (time() - $changed) >= ($days * DAY_IN_SECONDS);
    }

    public function enforce_password_expiration_admin() {
        if (!is_user_logged_in() || wp_doing_ajax() || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
            return;
        }

        global $pagenow;
        if ($pagenow === 'profile.php' || $pagenow === 'wp-login.php') {
            return;
        }

        if ($this->is_user_password_expired(get_current_user_id())) {
            wp_safe_redirect(add_query_arg('asbh_pwd_expired', '1', admin_url('profile.php')) . '#password');
            exit;
        }
    }

    public function enforce_password_expiration_front() {
        if (!is_user_logged_in() || is_admin() || wp_doing_ajax() || (defined('REST_REQUEST') && REST_REQUEST)) {
            return;
        }

        if ($this->is_user_password_expired(get_current_user_id())) {
            wp_safe_redirect(add_query_arg('asbh_pwd_expired', '1', admin_url('profile.php')) . '#password');
            exit;
        }
    }

    public function render_password_expiry_notice() {
        if (!is_user_logged_in()) {
            return;
        }
        $uid = get_current_user_id();
        if ($this->is_user_password_expired($uid)) {
            $days = max(1, intval(get_option('asbh_pwd_expiry_days', 90)));
            echo '<div class="notice notice-error"><p><strong>Срок действия пароля истёк (' . esc_html((string) $days) . ' дн.).</strong> Пожалуйста, установите новый пароль на этой странице, чтобы продолжить работу.</p></div>';
        }
    }

    /* ==========================================================
       2. REST API и уязвимые функции WordPress
    ========================================================== */

    public function filter_rest_authentication($result) {
        if (is_wp_error($result) || true === $result) {
            return $result;
        }

        $mode = (string) get_option('asbh_rest_api_mode', 'default');
        if ($mode === 'default') {
            return $result;
        }

        $route = '';
        if (!empty($GLOBALS['wp']->query_vars['rest_route'])) {
            $route = ltrim((string) $GLOBALS['wp']->query_vars['rest_route'], '/');
        } elseif (!empty($_SERVER['REQUEST_URI'])) {
            $prefix = trailingslashit(rest_get_url_prefix());
            $uri    = (string) $_SERVER['REQUEST_URI'];
            $pos    = strpos($uri, '/' . $prefix);
            if ($pos !== false) {
                $route = ltrim(substr($uri, $pos + strlen('/' . $prefix)), '/');
                $qpos  = strpos($route, '?');
                if ($qpos !== false) {
                    $route = substr($route, 0, $qpos);
                }
            }
        }

        // Собственный REST API плагина остаётся доступен авторизованным администраторам
        if (strpos($route, 'asb/v1') === 0 && current_user_can('manage_options')) {
            return $result;
        }

        // Белый список префиксов маршрутов (например, wc/v3, contact-form-7/v1)
        $whitelist_raw = (string) get_option('asbh_rest_whitelist', '');
        if ($whitelist_raw !== '' && $route !== '') {
            $allowed = ASB_IP_Helper::parse_lines($whitelist_raw);
            foreach ($allowed as $prefix) {
                $clean = ltrim($prefix, '/');
                if ($clean !== '' && strpos($route, $clean) === 0) {
                    return $result;
                }
            }
        }

        if ($mode === 'auth_only' && !is_user_logged_in()) {
            return new WP_Error(
                'asbh_rest_auth_required',
                'Доступ к REST API разрешён только авторизованным пользователям.',
                ['status' => 401]
            );
        }

        if ($mode === 'admins_only' && !current_user_can('manage_options')) {
            return new WP_Error(
                'asbh_rest_admins_only',
                'Доступ к REST API ограничен администраторами.',
                ['status' => 403]
            );
        }

        if ($mode === 'disabled') {
            return new WP_Error(
                'asbh_rest_disabled',
                'REST API отключён политикой безопасности сайта.',
                ['status' => 403]
            );
        }

        return $result;
    }

    public function strip_rest_link_header($headers) {
        if (!is_array($headers)) {
            return $headers;
        }
        foreach ($headers as $key => $val) {
            if (strtolower((string) $key) === 'link' && is_string($val) && stripos($val, 'api.w.org') !== false) {
                unset($headers[$key]);
            }
        }
        return $headers;
    }

    public function strip_pingback_header($headers) {
        if (is_array($headers)) {
            unset($headers['X-Pingback'], $headers['x-pingback']);
        }
        return $headers;
    }

    public function strip_wp_version_query($src) {
        if (!is_string($src) || $src === '') {
            return $src;
        }
        global $wp_version;
        if (!empty($wp_version) && strpos($src, 'ver=' . $wp_version) !== false) {
            $src = remove_query_arg('ver', $src);
        }
        return $src;
    }

    public function block_file_editor_caps($caps, $cap) {
        if (in_array($cap, ['edit_themes', 'edit_plugins'], true)) {
            return ['do_not_allow'];
        }
        return $caps;
    }

    public function remove_pingback_xmlrpc_methods($methods) {
        if (is_array($methods)) {
            unset($methods['pingback.ping'], $methods['pingback.extensions.getPingbacks']);
        }
        return $methods;
    }

    public function disable_self_pingbacks(&$links) {
        $home = home_url();
        foreach ($links as $idx => $link) {
            if (strpos((string) $link, $home) === 0) {
                unset($links[$idx]);
            }
        }
    }

    public function send_security_headers() {
        if (headers_sent()) {
            return;
        }
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
    }

    /* ==========================================================
       3. Защита от User Enumeration
    ========================================================== */

    public function block_author_enumeration() {
        if (is_admin() || current_user_can('manage_options')) {
            return;
        }

        $is_numeric_author = (isset($_GET['author']) && preg_match('/^\d+$/', (string) $_GET['author']))
            || (!empty($_SERVER['QUERY_STRING']) && preg_match('/(?:^|&)author=\d+/i', (string) $_SERVER['QUERY_STRING']));

        $block_archives = get_option('asbh_user_enum_block_archives', '0') === '1' && is_author();

        if ($is_numeric_author || $block_archives) {
            $action = (string) get_option('asbh_user_enum_action', '403');
            if (class_exists('Advanced_Security_Blocker')) {
                $asb = Advanced_Security_Blocker::get_instance();
                $ip  = $asb->get_user_ip();
                $ua  = $asb->detect_request_user_agent();
                $loc = $asb->integrations()->format_location_for_ip($ip, $action === '403');
                $uri = substr(sanitize_text_field((string) ($_SERVER['REQUEST_URI'] ?? '/')), 0, 140);
                $asb->log_attack($ip, 'user_enumeration', $uri, $ua, $loc);
                if ($action === '403') {
                    $asb->integrations()->send_attack_telegram_alert([
                        'ip'          => $ip,
                        'attack_type' => 'user_enumeration',
                        'block_mode'  => '403 Forbidden',
                        'location'    => $loc,
                        'user_agent'  => $ua,
                        'details'     => 'URI: ' . $uri,
                    ], 600);
                }
            }
            if ($action === 'redirect') {
                wp_safe_redirect(home_url('/'), 301);
                exit;
            }
            $this->send_safe_403_html(
                '403 Forbidden',
                'Доступ запрещён политикой защиты от перебора пользователей.'
            );
        }
    }

    public function restrict_rest_users_endpoints($endpoints) {
        if (!is_array($endpoints) || current_user_can('list_users')) {
            return $endpoints;
        }
        unset($endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)']);
        return $endpoints;
    }

    public function remove_users_sitemap_provider($provider, $name) {
        return ($name === 'users') ? false : $provider;
    }

    public function strip_oembed_author_data($data) {
        if (is_array($data)) {
            unset($data['author_name'], $data['author_url']);
        }
        return $data;
    }

    public function mask_login_error_message($error) {
        return '<strong>Ошибка:</strong> Неверное имя пользователя или пароль.';
    }

    /* ==========================================================
       4. Актуализация HTTP-заголовков Expires и Last-Modified
    ========================================================== */

    private function should_emit_fresh_headers() {
        if (is_admin() || is_user_logged_in() || wp_doing_ajax() || wp_doing_cron()) {
            return false;
        }
        if ((defined('REST_REQUEST') && REST_REQUEST) || (defined('DONOTCACHEPAGE') && DONOTCACHEPAGE)) {
            return false;
        }
        if (function_exists('http_response_code')) {
            $code = (int) http_response_code();
            if ($code >= 400) {
                return false;
            }
        }
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        if ($method !== 'GET' && $method !== 'HEAD') {
            return false;
        }
        if ((function_exists('is_cart') && is_cart())
            || (function_exists('is_checkout') && is_checkout())
            || (function_exists('is_account_page') && is_account_page())
        ) {
            return false;
        }
        return true;
    }

    private function compute_last_modified_timestamp() {
        $mode = (string) get_option('asbh_headers_last_mod_mode', 'post_or_now');
        if ($mode === 'now') {
            return time();
        }

        if (is_singular()) {
            $ts = get_post_modified_time('U', true);
            if ($ts && intval($ts) > 0) {
                return intval($ts);
            }
        }

        $latest = get_lastpostmodified('GMT');
        if ($latest) {
            $ts = strtotime($latest . ' GMT');
            if ($ts && $ts > 0) {
                return $ts;
            }
        }

        return time();
    }

    public function filter_fresh_cache_headers($headers) {
        if (!is_array($headers) || !$this->should_emit_fresh_headers()) {
            return $headers;
        }

        $last_mod_ts = $this->compute_last_modified_timestamp();
        $ttl         = max(0, min(31536000, intval(get_option('asbh_headers_expires_ttl', 3600))));

        $headers['Last-Modified'] = gmdate('D, d M Y H:i:s', $last_mod_ts) . ' GMT';
        $headers['Expires']       = gmdate('D, d M Y H:i:s', time() + $ttl) . ' GMT';
        if ($ttl > 0) {
            $headers['Cache-Control'] = 'public, max-age=' . $ttl;
        } else {
            $headers['Cache-Control'] = 'no-cache, must-revalidate';
        }
        return $headers;
    }

    public function emit_fresh_cache_headers() {
        if (headers_sent() || !$this->should_emit_fresh_headers()) {
            return;
        }

        $last_mod_ts  = $this->compute_last_modified_timestamp();
        $ttl          = max(0, min(31536000, intval(get_option('asbh_headers_expires_ttl', 3600))));
        $last_mod_gmt = gmdate('D, d M Y H:i:s', $last_mod_ts) . ' GMT';
        $expires_gmt  = gmdate('D, d M Y H:i:s', time() + $ttl) . ' GMT';

        header('Last-Modified: ' . $last_mod_gmt, true);
        header('Expires: ' . $expires_gmt, true);
        if ($ttl > 0) {
            header('Cache-Control: public, max-age=' . $ttl, true);
        } else {
            header('Cache-Control: no-cache, must-revalidate', true);
        }

        if (get_option('asbh_headers_support_304', '0') === '1' && !empty($_SERVER['HTTP_IF_MODIFIED_SINCE'])) {
            $client_since = strtotime(trim((string) $_SERVER['HTTP_IF_MODIFIED_SINCE']));
            if ($client_since !== false && $client_since >= $last_mod_ts) {
                status_header(304);
                exit;
            }
        }
    }

    /* ==========================================================
       5. Лёгкий WAF (Web Application Firewall)
    ========================================================== */

    public function run_waf_inspection() {
        if (wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
            return;
        }

        // Не мешаем авторизованным администраторам и белым IP
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }

        $ip = class_exists('ASB_IP_Helper') ? ASB_IP_Helper::get_user_ip() : ($_SERVER['REMOTE_ADDR'] ?? '');
        if ($ip !== '' && class_exists('Advanced_Security_Blocker')) {
            if (Advanced_Security_Blocker::get_instance()->is_ip_whitelisted($ip)) {
                return;
            }
        }

        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        $wl_paths = ASB_IP_Helper::parse_lines((string) get_option('asbh_waf_whitelist_paths', "/wp-admin/\n/wp-login.php\n/wp-cron.php"));
        foreach ($wl_paths as $prefix) {
            if ($prefix !== '' && strpos($uri, $prefix) === 0) {
                return;
            }
        }

        $catalog = self::get_waf_rules_catalog();

        // Проверка протокольных аномалий (WAF-PROTO-01)
        if (get_option('asbh_waf_rule_proto', '1') === '1') {
            $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
            if (in_array($method, ['TRACE', 'TRACK', 'DEBUG'], true)) {
                $this->handle_waf_hit($catalog['proto'], $ip, $uri, 'HTTP Method: ' . $method);
                return;
            }
            if (strlen($uri) > 2048) {
                $this->handle_waf_hit($catalog['proto'], $ip, substr($uri, 0, 120) . '...', 'URI length > 2048');
                return;
            }
        }

        // Собираем проверяемые векторы с ограничением длины против ReDoS
        $vectors = [
            'uri'   => substr($uri . ' ' . rawurldecode($uri), 0, 16384),
            'query' => substr((string) ($_SERVER['QUERY_STRING'] ?? '') . ' ' . rawurldecode((string) ($_SERVER['QUERY_STRING'] ?? '')), 0, 16384),
            'ua'    => substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 2048),
        ];

        if (!empty($_POST) && is_array($_POST)) {
            $count = 0;
            $post_parts = [];
            foreach ($_POST as $k => $v) {
                if (++$count > 64) {
                    break;
                }
                if (is_scalar($v)) {
                    $post_parts[] = substr((string) $k, 0, 128) . '=' . substr((string) $v, 0, 4096);
                }
            }
            if (!empty($post_parts)) {
                $vectors['post'] = implode('&', $post_parts);
            }
        }

        // 1. Встроенные группы правил
        foreach ($catalog as $rule_key => $rule) {
            if ($rule_key === 'proto' || empty($rule['patterns'])) {
                continue;
            }
            if (get_option($rule['option'], '1') !== '1') {
                continue;
            }

            foreach ($vectors as $vec_name => $payload) {
                if ($payload === '') {
                    continue;
                }
                foreach ($rule['patterns'] as $regex) {
                    if (@preg_match($regex, $payload, $m)) {
                        $snippet = isset($m[0]) ? substr((string) $m[0], 0, 90) : $vec_name;
                        $this->handle_waf_hit($rule, $ip, $uri, $vec_name . ': ' . $snippet);
                        return;
                    }
                }
            }
        }

        // 2. Пользовательские правила WAF (asbh_waf_custom_rules)
        $custom_raw = (string) get_option('asbh_waf_custom_rules', '');
        if ($custom_raw !== '') {
            $parsed = self::parse_custom_waf_rules($custom_raw);
            foreach ($parsed['rules'] as $crule) {
                $hit_detail = $this->match_custom_waf_rule($crule, $vectors);
                if ($hit_detail !== null) {
                    $this->handle_waf_hit([
                        'id'    => $crule['id'],
                        'title' => $crule['description'],
                    ], $ip, $uri, $hit_detail);
                    return;
                }
            }
        }
    }

    /**
     * Разбирает и валидирует пользовательские правила WAF.
     *
     * Формат строки:
     *   TARGET | TYPE | PATTERN | DESCRIPTION
     * или краткий формат:
     *   PATTERN  (по умолчанию: all | contains | PATTERN | Пользовательское правило)
     *
     * @param string $raw_text
     * @return array{rules: array<int, array<string, string>>, errors: string[]}
     */
    public static function parse_custom_waf_rules($raw_text) {
        $rules   = [];
        $errors  = [];
        $lines   = preg_split('/\r\n|\r|\n/', (string) $raw_text);
        $allowed_targets = ['all', 'uri', 'query', 'post', 'ua'];
        $allowed_types   = ['contains', 'regex'];

        if (!is_array($lines)) {
            return ['rules' => $rules, 'errors' => $errors];
        }

        $idx = 0;
        foreach ($lines as $line_no => $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || strpos($trimmed, '#') === 0 || strpos($trimmed, '//') === 0) {
                continue;
            }

            if (count($rules) >= 100) {
                $errors[] = 'Превышен лимит в 100 пользовательских правил WAF.';
                break;
            }

            $human_line = $line_no + 1;
            $parts      = array_map('trim', explode('|', $trimmed, 4));

            if (count($parts) === 1) {
                $target      = 'all';
                $type        = 'contains';
                $pattern     = $parts[0];
                $description = 'Пользовательское правило #' . ($idx + 1);
            } elseif (count($parts) >= 3) {
                $target      = strtolower($parts[0]);
                $type        = strtolower($parts[1]);
                $pattern     = $parts[2];
                $description = isset($parts[3]) && $parts[3] !== ''
                    ? $parts[3]
                    : ('Пользовательское правило #' . ($idx + 1));
            } else {
                $errors[] = sprintf('Строка %d: укажите формат «область | тип | шаблон | пояснение» или просто подстроку.', $human_line);
                continue;
            }

            if (!in_array($target, $allowed_targets, true)) {
                $errors[] = sprintf('Строка %d: неизвестная область «%s» (допустимы: all, uri, query, post, ua).', $human_line, $target);
                continue;
            }
            if (!in_array($type, $allowed_types, true)) {
                $errors[] = sprintf('Строка %d: неизвестный тип «%s» (допустимы: contains, regex).', $human_line, $type);
                continue;
            }
            if ($pattern === '' || strlen($pattern) > 256) {
                $errors[] = sprintf('Строка %d: шаблон должен быть от 1 до 256 символов.', $human_line);
                continue;
            }

            $compiled = $pattern;
            if ($type === 'regex') {
                // Базовая защита от катастрофического бэктрекинга (ReDoS)
                if (preg_match('/(\+|\*|\{\d+,\d*\})\s*\)?\s*(\+|\*|\{\d+,)/', $pattern)) {
                    $errors[] = sprintf('Строка %d: небезопасное регулярное выражение (вложенные квантификаторы, риск ReDoS).', $human_line);
                    continue;
                }
                $compiled = self::compile_custom_regex($pattern);
                if (@preg_match($compiled, '') === false) {
                    $errors[] = sprintf('Строка %d: синтаксическая ошибка в регулярном выражении «%s».', $human_line, $pattern);
                    continue;
                }
            }

            $idx++;
            $rules[] = [
                'id'          => sprintf('WAF-CUSTOM-%02d', $idx),
                'target'      => $target,
                'type'        => $type,
                'pattern'     => $pattern,
                'compiled'    => $compiled,
                'description' => substr(sanitize_text_field($description), 0, 180),
                'line'        => (string) $human_line,
            ];
        }

        return ['rules' => $rules, 'errors' => $errors];
    }

    /**
     * Приводит пользовательский шаблон regex к безопасному PCRE-формату с разделителем ~.
     *
     * @param string $pattern
     * @return string
     */
    private static function compile_custom_regex($pattern) {
        if (strlen($pattern) >= 2 && $pattern[0] === '/' && preg_match('/^\/(.+)\/([imsuxADSUXJ]*)$/', $pattern, $m)) {
            $body  = $m[1];
            $flags = str_replace('e', '', $m[2]); // Запрет модификатора /e
            if (strpos($flags, 'i') === false) {
                $flags .= 'i';
            }
            return '/' . $body . '/' . $flags;
        }
        return '~' . str_replace('~', '\~', $pattern) . '~i';
    }

    /**
     * Проверяет одно пользовательское правило WAF по подготовленным векторам.
     *
     * @param array<string, string> $crule
     * @param array<string, string> $vectors
     * @return string|null Детали совпадения или null
     */
    private function match_custom_waf_rule(array $crule, array $vectors) {
        $targets = ($crule['target'] === 'all') ? array_keys($vectors) : [$crule['target']];
        foreach ($targets as $vec_name) {
            if (empty($vectors[$vec_name])) {
                continue;
            }
            $payload = $vectors[$vec_name];
            if ($crule['type'] === 'contains') {
                if (stripos($payload, $crule['pattern']) !== false) {
                    return $vec_name . ': ' . substr($crule['pattern'], 0, 90);
                }
            } elseif ($crule['type'] === 'regex') {
                if (@preg_match($crule['compiled'], $payload, $m)) {
                    $snippet = isset($m[0]) ? substr((string) $m[0], 0, 90) : $crule['pattern'];
                    return $vec_name . ': ' . $snippet;
                }
            }
        }
        return null;
    }

    /**
     * Отдаёт чистый ответ HTTP 403 без кэширования и БЕЗ тега meta robots noindex
     * (в отличие от стандартного wp_die(), который добавляет <meta name="robots" content="noindex, follow">).
     *
     * @param string $title
     * @param string $message
     */
    private function send_safe_403_html($title, $message) {
        if (class_exists('Advanced_Security_Blocker')) {
            Advanced_Security_Blocker::send_nocache_block_headers(0);
        } else {
            if (!defined('DONOTCACHEPAGE')) {
                define('DONOTCACHEPAGE', true);
            }
            if (!defined('LSCACHE_NO_CACHE')) {
                define('LSCACHE_NO_CACHE', true);
            }
            if (!headers_sent()) {
                if (function_exists('header_remove')) {
                    @header_remove('X-Robots-Tag');
                }
                status_header(403);
                header('Content-Type: text/html; charset=utf-8', true);
                header('Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0', true);
                header('Pragma: no-cache', true);
                header('Expires: Wed, 11 Jan 1984 05:00:00 GMT', true);
                header('X-LiteSpeed-Cache-Control: no-cache', true);
                header('X-Accel-Expires: 0', true);
                header('CDN-Cache-Control: no-store', true);
            }
        }

        echo '<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>'
            . esc_html($title)
            . '</title><style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}.box{max-width:520px;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:28px;text-align:center}h1{margin:0 0 12px;font-size:22px;color:#f87171}p{margin:0;font-size:15px;line-height:1.5;color:#cbd5e1}</style></head><body><div class="box"><h1>'
            . esc_html($title)
            . '</h1><p>'
            . esc_html($message)
            . '</p></div></body></html>';
        exit;
    }

    private function handle_waf_hit(array $rule, $ip, $uri, $detail) {
        $mode        = (string) get_option('asbh_waf_mode', 'block');
        $attack_type = 'waf_' . strtolower((string) ($rule['id'] ?? 'rule'));
        $ua_raw      = isset($_SERVER['HTTP_USER_AGENT']) ? wp_unslash($_SERVER['HTTP_USER_AGENT']) : '';
        $ua_clean    = substr(sanitize_text_field((string) $ua_raw), 0, 255);
        $location    = '';
        $asb         = class_exists('Advanced_Security_Blocker') ? Advanced_Security_Blocker::get_instance() : null;

        if ($asb && $ip !== '') {
            $location = $asb->integrations()->format_location_for_ip($ip, $mode !== 'log');
        }

        $log = get_option($this->opt_waf_log, []);
        if (!is_array($log)) {
            $log = [];
        }
        array_unshift($log, [
            'time'        => current_time('Y-m-d H:i:s'),
            'ip'          => sanitize_text_field((string) $ip),
            'rule_id'     => $rule['id'],
            'title'       => $rule['title'],
            'attack_type' => $attack_type,
            'location'    => $location,
            'ua'          => $ua_clean,
            'uri'         => substr(sanitize_text_field((string) $uri), 0, 180),
            'detail'      => substr(sanitize_text_field((string) $detail), 0, 140),
            'action'      => $mode,
        ]);
        if (count($log) > self::MAX_WAF_LOG) {
            $log = array_slice($log, 0, self::MAX_WAF_LOG);
        }
        update_option($this->opt_waf_log, $log, false);

        if ($asb && $ip !== '') {
            $asb->log_attack($ip, $attack_type, $rule['id'] . ' ' . substr((string) $uri, 0, 120), $ua_clean, $location);
        }

        if ($mode === 'log') {
            return;
        }

        if ($mode === 'block_and_ban' && $ip !== '' && $asb) {
            $asb->block_ip_address($ip, $attack_type, 0, $attack_type, $ua_clean);
        } elseif ($ip !== '' && $asb) {
            $asb->integrations()->send_attack_telegram_alert([
                'ip'          => $ip,
                'attack_type' => $attack_type,
                'block_mode'  => 'WAF 403',
                'location'    => $location,
                'user_agent'  => $ua_clean,
                'details'     => $rule['id'] . ' · ' . substr(sanitize_text_field((string) $uri), 0, 120) . ($detail !== '' ? (' (' . substr(sanitize_text_field((string) $detail), 0, 80) . ')') : ''),
            ], 600);
        }

        $this->send_safe_403_html(
            '403 Forbidden — WAF',
            'Запрос заблокирован брандмауэром веб-приложений (WAF: ' . $rule['id'] . ').'
        );
    }

    /* ==========================================================
       6. Импорт и экспорт настроек (белый список опций)
    ========================================================== */

    /**
     * Строгая схема разрешённых для экспорта/импорта опций плагина и его модулей.
     *
     * @return array<string, array{type: string, secret?: bool, min?: int, max?: int}>
     */
    public static function get_settings_schema() {
        return [
            // Ядро ASB
            'asb_site_wide_blocking'        => ['type' => 'bool'],
            'asb_brute_force_enabled'       => ['type' => 'bool'],
            'asb_max_attempts'              => ['type' => 'int', 'min' => 1, 'max' => 100],
            'asb_time_window'               => ['type' => 'int', 'min' => 1, 'max' => 1440],
            'asb_block_duration'            => ['type' => 'int', 'min' => 1, 'max' => 43200],
            'asb_auto_add_to_htaccess'      => ['type' => 'bool'],
            'asb_email_notifications'       => ['type' => 'bool'],
            'asb_fail2ban_enabled'          => ['type' => 'bool'],
            'asb_external_blacklist'        => ['type' => 'bool'],
            'asb_clear_cache_enabled'       => ['type' => 'bool'],
            'asb_redis_shared_blocklist'    => ['type' => 'bool'],
            'asb_rate_limit_enabled'        => ['type' => 'bool'],
            'asb_geo_block_countries'       => ['type' => 'string'],
            'asb_dangerous_files'           => ['type' => 'textarea'],
            'asb_blocked_bots'              => ['type' => 'textarea'],
            'asb_blocked_ips_list'          => ['type' => 'textarea'],
            'asb_wp_blocked_ips'            => ['type' => 'textarea'],
            'asb_whitelist_ips'             => ['type' => 'textarea'],
            'asb_myipms_enabled'            => ['type' => 'bool'],
            'asb_myipms_mode'               => ['type' => 'enum', 'values' => ['htaccess', 'wp'], 'default' => 'htaccess'],
            'asb_myipms_schedule'           => ['type' => 'enum', 'values' => ['hourly', 'twicedaily', 'daily'], 'default' => 'hourly'],
            'asb_blacklist_sources'         => ['type' => 'array_keys'],
            'asb_blocked_per_page'          => ['type' => 'int', 'min' => 5, 'max' => 200],
            'asb_telegram_instant_alerts'   => ['type' => 'bool'],
            'asb_telegram_daily_report'     => ['type' => 'bool'],
            'asb_telegram_report_time'      => ['type' => 'string'],
            // Секреты (экспортируются только по явному выбору)
            'asb_telegram_token'            => ['type' => 'string', 'secret' => true],
            'asb_telegram_chat_id'          => ['type' => 'string', 'secret' => true],
            'asb_cloudflare_email'          => ['type' => 'string', 'secret' => true],
            'asb_cloudflare_api_key'        => ['type' => 'string', 'secret' => true],
            'asb_cloudflare_zone_id'        => ['type' => 'string', 'secret' => true],

            // Модуль Email Blocker
            'sdb_blocked_list'              => ['type' => 'textarea'],
            'sdb_allowed_list'              => ['type' => 'textarea'],
            'sdb_mode_strict'               => ['type' => 'bool'],
            'sdb_live_check_enabled'        => ['type' => 'bool'],
            'sdb_mx_check_enabled'          => ['type' => 'bool'],
            'sdb_sfs_check_enabled'         => ['type' => 'bool'],
            'sdb_ext_enabled'               => ['type' => 'bool'],
            'sdb_ext_sources'               => ['type' => 'array_keys'],
            'sdb_ext_schedule'              => ['type' => 'enum', 'values' => ['twicedaily', 'daily', 'weekly'], 'default' => 'daily'],

            // Модуль TXT IP Logger
            'stl_enabled'                   => ['type' => 'bool'],
            'stl_skip_admin'                => ['type' => 'bool'],
            'stl_excluded_ips'              => ['type' => 'textarea'],
            'stl_max_file_mb'               => ['type' => 'int', 'min' => 0, 'max' => 500],

            // Модуль Hardening / WAF
            'asbh_pwd_strength_enabled'     => ['type' => 'bool'],
            'asbh_pwd_min_length'           => ['type' => 'int', 'min' => 8, 'max' => 64],
            'asbh_pwd_req_upper'            => ['type' => 'bool'],
            'asbh_pwd_req_lower'            => ['type' => 'bool'],
            'asbh_pwd_req_digit'            => ['type' => 'bool'],
            'asbh_pwd_req_special'          => ['type' => 'bool'],
            'asbh_pwd_forbid_common'        => ['type' => 'bool'],
            'asbh_pwd_history_enabled'      => ['type' => 'bool'],
            'asbh_pwd_history_depth'        => ['type' => 'int', 'min' => 1, 'max' => 20],
            'asbh_pwd_expiry_mode'          => ['type' => 'enum', 'values' => ['permanent', 'timed'], 'default' => 'permanent'],
            'asbh_pwd_expiry_days'          => ['type' => 'int', 'min' => 1, 'max' => 3650],
            'asbh_pwd_expiry_roles'         => ['type' => 'array_keys'],
            'asbh_rest_api_mode'            => ['type' => 'enum', 'values' => ['default', 'auth_only', 'admins_only', 'disabled'], 'default' => 'default'],
            'asbh_rest_whitelist'           => ['type' => 'textarea'],
            'asbh_rest_remove_link'         => ['type' => 'bool'],
            'asbh_disable_xmlrpc'           => ['type' => 'bool'],
            'asbh_hide_wp_version'          => ['type' => 'bool'],
            'asbh_remove_head_bloat'        => ['type' => 'bool'],
            'asbh_disable_file_editor'      => ['type' => 'bool'],
            'asbh_disable_pingbacks'        => ['type' => 'bool'],
            'asbh_security_headers'         => ['type' => 'bool'],
            'asbh_user_enum_enabled'        => ['type' => 'bool'],
            'asbh_user_enum_action'         => ['type' => 'enum', 'values' => ['403', 'redirect'], 'default' => '403'],
            'asbh_user_enum_block_archives' => ['type' => 'bool'],
            'asbh_user_enum_generic_login'  => ['type' => 'bool'],
            'asbh_headers_fresh_enabled'    => ['type' => 'bool'],
            'asbh_headers_expires_ttl'      => ['type' => 'int', 'min' => 0, 'max' => 31536000],
            'asbh_headers_last_mod_mode'    => ['type' => 'enum', 'values' => ['post_or_now', 'now'], 'default' => 'post_or_now'],
            'asbh_headers_support_304'      => ['type' => 'bool'],
            'asbh_waf_enabled'              => ['type' => 'bool'],
            'asbh_waf_mode'                 => ['type' => 'enum', 'values' => ['log', 'block', 'block_and_ban'], 'default' => 'block'],
            'asbh_waf_rule_sqli'            => ['type' => 'bool'],
            'asbh_waf_rule_xss'             => ['type' => 'bool'],
            'asbh_waf_rule_lfi'             => ['type' => 'bool'],
            'asbh_waf_rule_rce'             => ['type' => 'bool'],
            'asbh_waf_rule_query'           => ['type' => 'bool'],
            'asbh_waf_rule_proto'           => ['type' => 'bool'],
            'asbh_waf_whitelist_paths'      => ['type' => 'textarea'],
            'asbh_waf_custom_rules'         => ['type' => 'textarea'],
        ];
    }

    private function sanitize_schema_value($raw, array $spec) {
        switch ($spec['type']) {
            case 'bool':
                return ($raw === '1' || $raw === 1 || $raw === true) ? '1' : '0';
            case 'int':
                $val = intval($raw);
                if (isset($spec['min'])) {
                    $val = max($spec['min'], $val);
                }
                if (isset($spec['max'])) {
                    $val = min($spec['max'], $val);
                }
                return (string) $val;
            case 'enum':
                $val = is_scalar($raw) ? sanitize_key((string) $raw) : '';
                if (!empty($spec['values']) && in_array($val, $spec['values'], true)) {
                    return $val;
                }
                return (string) ($spec['default'] ?? '');
            case 'array_keys':
                if (!is_array($raw)) {
                    return [];
                }
                return array_values(array_unique(array_filter(array_map('sanitize_key', $raw))));
            case 'textarea':
                return is_string($raw) ? sanitize_textarea_field($raw) : '';
            case 'string':
            default:
                return is_scalar($raw) ? sanitize_text_field((string) $raw) : '';
        }
    }

    /* ==========================================================
       AJAX-обработчики
    ========================================================== */

    private function verify_admin_ajax($die_on_fail = false) {
        if (!current_user_can('manage_options')) {
            if ($die_on_fail) {
                wp_die('Недостаточно прав', 'Forbidden', ['response' => 403]);
            }
            wp_send_json_error(['message' => 'Недостаточно прав']);
        }
        check_ajax_referer('asb_ajax_nonce', 'nonce');
    }

    public function ajax_save_settings() {
        $this->verify_admin_ajax();

        $bool_fields = [
            'asbh_pwd_strength_enabled', 'asbh_pwd_req_upper', 'asbh_pwd_req_lower',
            'asbh_pwd_req_digit', 'asbh_pwd_req_special', 'asbh_pwd_forbid_common',
            'asbh_pwd_history_enabled', 'asbh_rest_remove_link', 'asbh_disable_xmlrpc',
            'asbh_hide_wp_version', 'asbh_remove_head_bloat', 'asbh_disable_file_editor',
            'asbh_disable_pingbacks', 'asbh_security_headers', 'asbh_user_enum_enabled',
            'asbh_user_enum_block_archives', 'asbh_user_enum_generic_login',
            'asbh_headers_fresh_enabled', 'asbh_headers_support_304',
            'asbh_waf_enabled', 'asbh_waf_rule_sqli', 'asbh_waf_rule_xss',
            'asbh_waf_rule_lfi', 'asbh_waf_rule_rce', 'asbh_waf_rule_query', 'asbh_waf_rule_proto',
        ];
        foreach ($bool_fields as $key) {
            update_option($key, !empty($_POST[$key]) ? '1' : '0');
        }

        // Числовые параметры с безопасными границами
        update_option('asbh_pwd_min_length',      (string) max(8, min(64, intval($_POST['asbh_pwd_min_length'] ?? 12))));
        update_option('asbh_pwd_history_depth',   (string) max(1, min(20, intval($_POST['asbh_pwd_history_depth'] ?? 5))));
        update_option('asbh_pwd_expiry_days',     (string) max(1, min(3650, intval($_POST['asbh_pwd_expiry_days'] ?? 90))));
        update_option('asbh_headers_expires_ttl', (string) max(0, min(31536000, intval($_POST['asbh_headers_expires_ttl'] ?? 3600))));

        // Перечисления
        $expiry_mode = sanitize_key($_POST['asbh_pwd_expiry_mode'] ?? 'permanent');
        if (!in_array($expiry_mode, ['permanent', 'timed'], true)) {
            $expiry_mode = 'permanent';
        }
        update_option('asbh_pwd_expiry_mode', $expiry_mode);

        $raw_roles = isset($_POST['asbh_pwd_expiry_roles']) && is_array($_POST['asbh_pwd_expiry_roles'])
            ? array_values(array_unique(array_filter(array_map('sanitize_key', wp_unslash($_POST['asbh_pwd_expiry_roles'])))))
            : [];
        update_option('asbh_pwd_expiry_roles', $raw_roles);

        $rest_mode = sanitize_key($_POST['asbh_rest_api_mode'] ?? 'default');
        if (!in_array($rest_mode, ['default', 'auth_only', 'admins_only', 'disabled'], true)) {
            $rest_mode = 'default';
        }
        update_option('asbh_rest_api_mode', $rest_mode);

        $enum_action = sanitize_key($_POST['asbh_user_enum_action'] ?? '403');
        if (!in_array($enum_action, ['403', 'redirect'], true)) {
            $enum_action = '403';
        }
        update_option('asbh_user_enum_action', $enum_action);

        $last_mod_mode = sanitize_key($_POST['asbh_headers_last_mod_mode'] ?? 'post_or_now');
        if (!in_array($last_mod_mode, ['post_or_now', 'now'], true)) {
            $last_mod_mode = 'post_or_now';
        }
        update_option('asbh_headers_last_mod_mode', $last_mod_mode);

        $waf_mode = sanitize_key($_POST['asbh_waf_mode'] ?? 'block');
        if (!in_array($waf_mode, ['log', 'block', 'block_and_ban'], true)) {
            $waf_mode = 'block';
        }
        update_option('asbh_waf_mode', $waf_mode);

        // Проверка пользовательских правил WAF перед сохранением
        $custom_waf_raw = isset($_POST['asbh_waf_custom_rules']) ? (string) wp_unslash($_POST['asbh_waf_custom_rules']) : '';
        $parsed_custom  = self::parse_custom_waf_rules($custom_waf_raw);
        if (!empty($parsed_custom['errors'])) {
            wp_send_json_error([
                'message' => 'Ошибка в пользовательских правилах WAF: ' . implode(' ', array_slice($parsed_custom['errors'], 0, 3)),
            ]);
        }

        // Текстовые списки
        update_option('asbh_rest_whitelist',      sanitize_textarea_field(wp_unslash($_POST['asbh_rest_whitelist'] ?? '')));
        update_option('asbh_waf_whitelist_paths', sanitize_textarea_field(wp_unslash($_POST['asbh_waf_whitelist_paths'] ?? "/wp-admin/\n/wp-login.php\n/wp-cron.php")));
        update_option('asbh_waf_custom_rules',    sanitize_textarea_field($custom_waf_raw));

        wp_send_json_success([
            'message'            => 'Настройки безопасности, паролей, REST API и WAF сохранены.',
            'custom_rules_count' => count($parsed_custom['rules']),
            'custom_rules_html'  => $this->render_custom_rules_modal_rows($parsed_custom['rules']),
        ]);
    }

    public function ajax_export_settings() {
        $this->verify_admin_ajax(true);

        $include_secrets = !empty($_GET['include_secrets']) && $_GET['include_secrets'] === '1';
        $schema          = self::get_settings_schema();
        $exported        = [];

        foreach ($schema as $key => $spec) {
            if (!empty($spec['secret']) && !$include_secrets) {
                continue;
            }
            $val = get_option($key, null);
            if ($val !== null) {
                $exported[$key] = $val;
            }
        }

        $payload = [
            'schema'           => 'asb-settings-v1',
            'plugin_version'   => defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1',
            'exported_at'      => current_time('c'),
            'site_url'         => home_url('/'),
            'includes_secrets' => $include_secrets,
            'options'          => $exported,
        ];

        $filename = 'asb-settings-' . wp_date('Y-m-d_His') . '.json';
        nocache_headers();
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        echo wp_json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    public function ajax_import_settings() {
        $this->verify_admin_ajax();

        $raw_json = isset($_POST['settings_json']) ? (string) wp_unslash($_POST['settings_json']) : '';
        if ($raw_json === '') {
            wp_send_json_error(['message' => 'Файл или JSON-текст настроек пуст.']);
        }
        if (strlen($raw_json) > 524288) {
            wp_send_json_error(['message' => 'Размер файла импорта превышает допустимый лимит 512 КБ.']);
        }

        $decoded = json_decode($raw_json, true);
        if (!is_array($decoded) || ($decoded['schema'] ?? '') !== 'asb-settings-v1' || !isset($decoded['options']) || !is_array($decoded['options'])) {
            wp_send_json_error(['message' => 'Неверный формат JSON. Ожидается экспорт Advanced Security IP Blocker (asb-settings-v1).']);
        }

        $schema   = self::get_settings_schema();
        $imported = 0;
        $skipped  = 0;

        foreach ($decoded['options'] as $key => $raw_val) {
            if (!is_string($key) || !isset($schema[$key])) {
                $skipped++;
                continue;
            }
            $clean = $this->sanitize_schema_value($raw_val, $schema[$key]);
            update_option($key, $clean);
            $imported++;
        }

        wp_send_json_success([
            'message'  => sprintf('Импорт завершён: применено параметров — %d, пропущено — %d. Обновите страницу для отображения новых значений.', $imported, $skipped),
            'imported' => $imported,
            'skipped'  => $skipped,
        ]);
    }

    public function ajax_get_waf_log() {
        $this->verify_admin_ajax();

        $log = get_option($this->opt_waf_log, []);
        if (!is_array($log)) {
            $log = [];
        }

        $asb = class_exists('Advanced_Security_Blocker') ? Advanced_Security_Blocker::get_instance() : null;

        ob_start();
        if (empty($log)) {
            echo '<p class="description">Журнал WAF пока пуст.</p>';
        } else {
            echo '<div class="asb-table-responsive"><table class="asb-table"><thead><tr><th>Время</th><th>IP</th><th>Местоположение</th><th>Тип атаки / Правило</th><th>Режим</th><th>User-Agent</th><th>URI / Детали</th></tr></thead><tbody>';
            foreach (array_slice($log, 0, 50) as $row) {
                $row_ip     = (string) ($row['ip'] ?? '');
                $row_rule   = (string) ($row['rule_id'] ?? '');
                $row_type   = (string) ($row['attack_type'] ?? ('waf_' . strtolower($row_rule)));
                $row_loc    = trim((string) ($row['location'] ?? ''));
                if ($row_loc === '' && $asb && $row_ip !== '') {
                    $row_loc = $asb->integrations()->format_location_for_ip($row_ip, false);
                }
                $row_ua     = (string) ($row['ua'] ?? '');
                $ua_short   = strlen($row_ua) > 48 ? (substr($row_ua, 0, 48) . '...') : $row_ua;
                $meta       = $asb ? $asb->analytics()->get_attack_type_meta($row_type) : ['label' => ($row['title'] ?? 'WAF'), 'tag' => '#waf', 'badge' => 'asb-badge-danger'];

                echo '<tr>';
                echo '<td><code>' . esc_html($row['time'] ?? '') . '</code></td>';
                echo '<td><span class="asb-ip-code">' . esc_html($row_ip) . '</span></td>';
                echo '<td class="asb-loc-cell">' . ($row_loc !== '' ? esc_html($row_loc) : '<span class="asb-muted">—</span>') . '</td>';
                echo '<td><span class="asb-badge ' . esc_attr($meta['badge']) . '">' . esc_html($meta['label']) . '</span><div class="asb-attack-sub"><code>' . esc_html($row_rule) . '</code> ' . esc_html($meta['tag']) . '</div></td>';
                echo '<td>' . esc_html($row['action'] ?? '') . '</td>';
                echo '<td class="asb-ua-cell" title="' . esc_attr($row_ua) . '">' . ($ua_short !== '' ? esc_html($ua_short) : '<span class="asb-muted">—</span>') . '</td>';
                echo '<td><code>' . esc_html($row['uri'] ?? '') . '</code><br><small>' . esc_html($row['detail'] ?? '') . '</small></td>';
                echo '</tr>';
            }
            echo '</tbody></table></div>';
        }
        $html = ob_get_clean();

        wp_send_json_success([
            'html'  => $html,
            'count' => count($log),
        ]);
    }

    public function ajax_clear_waf_log() {
        $this->verify_admin_ajax();
        update_option($this->opt_waf_log, [], false);
        wp_send_json_success(['message' => 'Журнал WAF очищен.']);
    }

    /**
     * AJAX-тестирование произвольной строки против встроенных и пользовательских правил WAF.
     */
    public function ajax_test_waf_rule() {
        $this->verify_admin_ajax();

        $target      = sanitize_key($_POST['target'] ?? 'uri');
        $sample      = isset($_POST['sample']) ? substr((string) wp_unslash($_POST['sample']), 0, 4096) : '';
        $custom_raw  = isset($_POST['custom_rules']) ? (string) wp_unslash($_POST['custom_rules']) : (string) get_option('asbh_waf_custom_rules', '');

        if ($sample === '') {
            wp_send_json_error(['message' => 'Введите тестовую строку для проверки WAF.']);
        }
        if (!in_array($target, ['uri', 'query', 'post', 'ua'], true)) {
            $target = 'uri';
        }

        $parsed_custom = self::parse_custom_waf_rules($custom_raw);
        if (!empty($parsed_custom['errors'])) {
            wp_send_json_error(['message' => 'Сначала исправьте ошибки в своих правилах: ' . $parsed_custom['errors'][0]]);
        }

        $vectors = [
            'uri'   => '',
            'query' => '',
            'post'  => '',
            'ua'    => '',
        ];
        $vectors[$target] = $sample . ' ' . rawurldecode($sample);

        $matches = [];
        $catalog = self::get_waf_rules_catalog();

        if ($target === 'uri' && strlen($sample) > 2048) {
            $matches[] = [
                'id'      => $catalog['proto']['id'],
                'title'   => $catalog['proto']['title'],
                'source'  => 'Встроенное',
                'detail'  => 'URI length > 2048',
            ];
        }

        foreach ($catalog as $rule_key => $rule) {
            if ($rule_key === 'proto' || empty($rule['patterns'])) {
                continue;
            }
            foreach ($rule['patterns'] as $regex) {
                if (@preg_match($regex, $vectors[$target], $m)) {
                    $matches[] = [
                        'id'      => $rule['id'],
                        'title'   => $rule['title'],
                        'source'  => 'Встроенное',
                        'detail'  => isset($m[0]) ? substr((string) $m[0], 0, 90) : $target,
                    ];
                    break;
                }
            }
        }

        foreach ($parsed_custom['rules'] as $crule) {
            $hit = $this->match_custom_waf_rule($crule, $vectors);
            if ($hit !== null) {
                $matches[] = [
                    'id'      => $crule['id'],
                    'title'   => $crule['description'],
                    'source'  => 'Пользовательское',
                    'detail'  => $hit,
                ];
            }
        }

        wp_send_json_success([
            'matched' => !empty($matches),
            'matches' => $matches,
        ]);
    }

    /**
     * Формирует HTML-строки пользовательских правил WAF для модального окна.
     *
     * @param array<int, array<string, string>> $custom_rules
     * @return string
     */
    private function render_custom_rules_modal_rows(array $custom_rules) {
        if (empty($custom_rules)) {
            return '<tr class="asb-waf-empty-row"><td colspan="5" style="text-align:center;color:#64748b;padding:18px;">Пользовательские правила WAF пока не добавлены. Вы можете прописать их в поле «Свои правила WAF» во вкладке «Безопасность / WAF».</td></tr>';
        }

        $target_labels = [
            'all'   => 'Все векторы (URI, Query, POST, UA)',
            'uri'   => 'URI (путь)',
            'query' => 'Query String (?параметры)',
            'post'  => 'POST-данные форм',
            'ua'    => 'User-Agent',
        ];
        $type_labels = [
            'contains' => 'Подстрока (contains)',
            'regex'    => 'Регулярное выражение (regex)',
        ];

        $html = '';
        foreach ($custom_rules as $r) {
            $search_blob = strtolower($r['id'] . ' ' . $r['target'] . ' ' . $r['type'] . ' ' . $r['pattern'] . ' ' . $r['description']);
            $html .= '<tr class="asb-waf-modal-item" data-rule-group="custom" data-search="' . esc_attr($search_blob) . '">';
            $html .= '<td><code>' . esc_html($r['id']) . '</code></td>';
            $html .= '<td><span class="asb-badge asb-badge-info">' . esc_html($target_labels[$r['target']] ?? $r['target']) . '</span></td>';
            $html .= '<td><code>' . esc_html($type_labels[$r['type']] ?? $r['type']) . '</code></td>';
            $html .= '<td><code>' . esc_html($r['pattern']) . '</code></td>';
            $html .= '<td>' . esc_html($r['description']) . '</td>';
            $html .= '</tr>';
        }
        return $html;
    }

    public static function cleanup_on_uninstall() {
        foreach (array_keys(self::get_default_options()) as $key) {
            delete_option($key);
        }
        delete_option('asbh_module_init_ver');
        delete_option('asbh_waf_log');
    }

    /* ==========================================================
       Отрисовка вкладки и статуса в панели ASB
    ========================================================== */

    public function render_tab_button() {
        echo '<button type="button" class="asb-tab-btn" data-tab="tab-hardening"><span class="dashicons dashicons-shield-alt"></span> Безопасность / WAF</button>';
    }

    public function render_status_item() {
        $waf_on   = get_option('asbh_waf_enabled', '0') === '1';
        $enum_on  = get_option('asbh_user_enum_enabled', '0') === '1';
        $pwd_on   = get_option('asbh_pwd_strength_enabled', '0') === '1' || get_option('asbh_pwd_history_enabled', '0') === '1';
        $rest_mod = (string) get_option('asbh_rest_api_mode', 'default');

        echo '<li><span>WAF (PHP-фильтр атак)</span> ' . ($waf_on
            ? '<span class="asb-badge asb-badge-success">Вкл (' . esc_html((string) get_option('asbh_waf_mode', 'block')) . ')</span>'
            : '<span class="asb-badge asb-badge-muted">Выкл</span>') . '</li>';

        echo '<li><span>Защита User Enumeration</span> ' . ($enum_on
            ? '<span class="asb-badge asb-badge-success">Вкл</span>'
            : '<span class="asb-badge asb-badge-muted">Выкл</span>') . '</li>';

        echo '<li><span>Политика паролей</span> ' . ($pwd_on
            ? '<span class="asb-badge asb-badge-success">Активна</span>'
            : '<span class="asb-badge asb-badge-muted">Выкл</span>') . '</li>';

        echo '<li><span>REST API</span> ' . ($rest_mod !== 'default'
            ? '<span class="asb-badge asb-badge-info">' . esc_html($rest_mod) . '</span>'
            : '<span class="asb-badge asb-badge-muted">По умолчанию</span>') . '</li>';
    }

    public function render_tab_content($asb) {
        $all_roles     = function_exists('wp_roles') ? wp_roles()->get_names() : ['administrator' => 'Administrator', 'editor' => 'Editor'];
        $expiry_roles  = get_option('asbh_pwd_expiry_roles', ['administrator', 'editor']);
        if (!is_array($expiry_roles)) {
            $expiry_roles = [];
        }
        $waf_rules     = self::get_waf_rules_catalog();
        $waf_log       = get_option($this->opt_waf_log, []);
        $waf_log_count = is_array($waf_log) ? count($waf_log) : 0;
        ?>
        <div id="tab-hardening" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Расширенная безопасность, Политика паролей, REST API и WAF</h2>
                <div class="asb-btn-group">
                    <span class="asb-badge asb-badge-muted">Все защиты по умолчанию выключены</span>
                </div>
            </div>

            <div class="asb-alert asb-alert-info">
                Все опции в этом разделе изначально <strong>отключены</strong> для безопасного обновления. Включайте нужные политики пошагово и проверяйте работу сайта после применения.
            </div>

            <form method="post" id="asb-hardening-form">
                <!-- 1. Политика паролей -->
                <div class="asb-card">
                    <h3>1. Политика паролей: сложность, память паролей и срок действия</h3>
                    <table class="asb-form-table">
                        <tr>
                            <th>Проверка паролей на сложность:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_pwd_strength_enabled" value="1" <?php checked(get_option('asbh_pwd_strength_enabled', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Применяется при регистрации, смене пароля в профиле и сбросе пароля.</span>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_pwd_min_length">Требования к сложности:</label></th>
                            <td>
                                <div class="asb-inline-options">
                                    <label>Мин. длина:
                                        <input type="number" id="asbh_pwd_min_length" name="asbh_pwd_min_length" class="asb-input" style="width:84px;" min="8" max="64" value="<?php echo esc_attr((string) get_option('asbh_pwd_min_length', '12')); ?>">
                                    </label>
                                    <label><input type="checkbox" name="asbh_pwd_req_upper" value="1" <?php checked(get_option('asbh_pwd_req_upper', '1'), '1'); ?>> Заглавные буквы</label>
                                    <label><input type="checkbox" name="asbh_pwd_req_lower" value="1" <?php checked(get_option('asbh_pwd_req_lower', '1'), '1'); ?>> Строчные буквы</label>
                                    <label><input type="checkbox" name="asbh_pwd_req_digit" value="1" <?php checked(get_option('asbh_pwd_req_digit', '1'), '1'); ?>> Цифры</label>
                                    <label><input type="checkbox" name="asbh_pwd_req_special" value="1" <?php checked(get_option('asbh_pwd_req_special', '1'), '1'); ?>> Спецсимволы</label>
                                    <label><input type="checkbox" name="asbh_pwd_forbid_common" value="1" <?php checked(get_option('asbh_pwd_forbid_common', '1'), '1'); ?>> Запретить слабые / логин в пароле</label>
                                </div>
                            </td>
                        </tr>
                        <tr>
                            <th>Память паролей пользователей:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_pwd_history_enabled" value="1" <?php checked(get_option('asbh_pwd_history_enabled', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Запрещает устанавливать ранее использованный пароль (хранятся только солёные хеши WordPress).</span>
                                <div style="margin-top:8px;">
                                    <label for="asbh_pwd_history_depth">Глубина памяти (последних паролей):</label>
                                    <input type="number" id="asbh_pwd_history_depth" name="asbh_pwd_history_depth" class="asb-input" style="width:84px;" min="1" max="20" value="<?php echo esc_attr((string) get_option('asbh_pwd_history_depth', '5')); ?>">
                                </div>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_pwd_expiry_mode">Срок действия пароля:</label></th>
                            <td>
                                <select id="asbh_pwd_expiry_mode" name="asbh_pwd_expiry_mode" class="asb-select">
                                    <option value="permanent" <?php selected(get_option('asbh_pwd_expiry_mode', 'permanent'), 'permanent'); ?>>Постоянно (бессрочно)</option>
                                    <option value="timed" <?php selected(get_option('asbh_pwd_expiry_mode', 'permanent'), 'timed'); ?>>По времени (принудительная смена)</option>
                                </select>
                                <div id="asbh-pwd-expiry-options" style="margin-top:10px; <?php echo get_option('asbh_pwd_expiry_mode', 'permanent') === 'timed' ? '' : 'display:none;'; ?>">
                                    <label for="asbh_pwd_expiry_days">Срок действия (дней):</label>
                                    <input type="number" id="asbh_pwd_expiry_days" name="asbh_pwd_expiry_days" class="asb-input" style="width:96px;" min="1" max="3650" value="<?php echo esc_attr((string) get_option('asbh_pwd_expiry_days', '90')); ?>">
                                    <div class="asb-inline-options" style="margin-top:8px;">
                                        <span class="description" style="width:100%;">Применять к ролям:</span>
                                        <?php foreach ($all_roles as $role_slug => $role_name) : ?>
                                            <label>
                                                <input type="checkbox" name="asbh_pwd_expiry_roles[]" value="<?php echo esc_attr($role_slug); ?>" <?php checked(in_array($role_slug, $expiry_roles, true)); ?>>
                                                <?php echo esc_html(translate_user_role($role_name)); ?>
                                            </label>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                            </td>
                        </tr>
                    </table>
                </div>

                <!-- 2. REST API и уязвимые функции WordPress -->
                <div class="asb-card">
                    <h3>2. REST API и отключение уязвимых функций WordPress</h3>
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="asbh_rest_api_mode">Доступ к REST API:</label></th>
                            <td>
                                <select id="asbh_rest_api_mode" name="asbh_rest_api_mode" class="asb-select">
                                    <option value="default" <?php selected(get_option('asbh_rest_api_mode', 'default'), 'default'); ?>>Стандартный WordPress (отключено ограничение)</option>
                                    <option value="auth_only" <?php selected(get_option('asbh_rest_api_mode', 'default'), 'auth_only'); ?>>Только для авторизованных пользователей</option>
                                    <option value="admins_only" <?php selected(get_option('asbh_rest_api_mode', 'default'), 'admins_only'); ?>>Только для администраторов</option>
                                    <option value="disabled" <?php selected(get_option('asbh_rest_api_mode', 'default'), 'disabled'); ?>>Полностью отключить публичный REST API</option>
                                </select>
                                <p class="description">Маршруты плагина <code>asb/v1</code> остаются доступны авторизованным администраторам.</p>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_rest_whitelist">Исключения маршрутов REST API:</label></th>
                            <td>
                                <textarea id="asbh_rest_whitelist" name="asbh_rest_whitelist" rows="3" class="simple-textarea" placeholder="contact-form-7/v1&#10;wc/v3"><?php echo esc_textarea((string) get_option('asbh_rest_whitelist', '')); ?></textarea>
                                <p class="description">Префиксы маршрутов (по одному на строку), которым разрешён доступ даже при ограниченном REST API.</p>
                            </td>
                        </tr>
                        <tr>
                            <th>Убрать ссылку на REST API в ответе сервера:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_rest_remove_link" value="1" <?php checked(get_option('asbh_rest_remove_link', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Удаляет HTTP-заголовок <code>Link: &lt;.../wp-json/&gt;; rel="https://api.w.org/"</code>, тег из <code>&lt;head&gt;</code> и oEmbed discovery.</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Отключить XML-RPC:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_disable_xmlrpc" value="1" <?php checked(get_option('asbh_disable_xmlrpc', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Отключает <code>xmlrpc_enabled</code>, убирает <code>X-Pingback</code> и блокирует прямые запросы к <code>xmlrpc.php</code>.</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Скрыть версию WordPress:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_hide_wp_version" value="1" <?php checked(get_option('asbh_hide_wp_version', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Удаляет <code>meta generator</code>, версию из RSS и параметр <code>?ver=</code> у скриптов/стилей.</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Удалить RSD, WLWManifest, Shortlink и Emoji:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_remove_head_bloat" value="1" <?php checked(get_option('asbh_remove_head_bloat', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Очищает служебные ссылки обнаружения из <code>&lt;head&gt;</code> и HTTP-заголовков.</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Отключить редактор файлов тем и плагинов:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_disable_file_editor" value="1" <?php checked(get_option('asbh_disable_file_editor', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Запрещает права <code>edit_themes</code> и <code>edit_plugins</code> в админ-панели.</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Отключить Pingbacks и Self-Pingbacks:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_disable_pingbacks" value="1" <?php checked(get_option('asbh_disable_pingbacks', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Убирает методы <code>pingback.ping</code>, заголовок <code>X-Pingback</code> и внутренние пинги.</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Защитные HTTP-заголовки:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_security_headers" value="1" <?php checked(get_option('asbh_security_headers', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Добавляет <code>X-Content-Type-Options</code>, <code>X-Frame-Options</code>, <code>Referrer-Policy</code> и <code>Permissions-Policy</code>.</span>
                            </td>
                        </tr>
                    </table>
                </div>

                <!-- 3. Защита User Enumeration -->
                <div class="asb-card">
                    <h3>3. Защита от User Enumeration (перебор имён пользователей)</h3>
                    <table class="asb-form-table">
                        <tr>
                            <th>Включить защиту User Enumeration:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_user_enum_enabled" value="1" <?php checked(get_option('asbh_user_enum_enabled', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Блокирует <code>/?author=N</code>, скрывает <code>/wp-json/wp/v2/users</code>, убирает пользователей из XML Sitemap и oEmbed.</span>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_user_enum_action">Реакция на <code>/?author=N</code>:</label></th>
                            <td>
                                <select id="asbh_user_enum_action" name="asbh_user_enum_action" class="asb-select">
                                    <option value="403" <?php selected(get_option('asbh_user_enum_action', '403'), '403'); ?>>Вернуть HTTP 403 Forbidden</option>
                                    <option value="redirect" <?php selected(get_option('asbh_user_enum_action', '403'), 'redirect'); ?>>Перенаправить на главную (301)</option>
                                </select>
                                <div class="asb-inline-options" style="margin-top:8px;">
                                    <label><input type="checkbox" name="asbh_user_enum_block_archives" value="1" <?php checked(get_option('asbh_user_enum_block_archives', '0'), '1'); ?>> Также блокировать страницы архивов авторов (<code>/author/slug/</code>)</label>
                                    <label><input type="checkbox" name="asbh_user_enum_generic_login" value="1" <?php checked(get_option('asbh_user_enum_generic_login', '1'), '1'); ?>> Обезличивать ошибки входа (не сообщать, существует ли логин)</label>
                                </div>
                            </td>
                        </tr>
                    </table>
                </div>

                <!-- 4. Актуализация дат Expires и Last-Modified -->
                <div class="asb-card">
                    <h3>4. Актуализация заголовков <code>Expires</code> и <code>Last-Modified</code> в ответе сервера</h3>
                    <table class="asb-form-table">
                        <tr>
                            <th>Включить актуализацию заголовков:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_headers_fresh_enabled" value="1" <?php checked(get_option('asbh_headers_fresh_enabled', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Заменяет устаревшие даты (включая 1984 год WordPress) на актуальные GMT-даты для публичных GET/HEAD ответов (не затрагивает авторизованных пользователей и /wp-admin/).</span>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_headers_last_mod_mode">Источник <code>Last-Modified</code>:</label></th>
                            <td>
                                <select id="asbh_headers_last_mod_mode" name="asbh_headers_last_mod_mode" class="asb-select">
                                    <option value="post_or_now" <?php selected(get_option('asbh_headers_last_mod_mode', 'post_or_now'), 'post_or_now'); ?>>Дата изменения записи / последняя публикация сайта (рекомендуется)</option>
                                    <option value="now" <?php selected(get_option('asbh_headers_last_mod_mode', 'post_or_now'), 'now'); ?>>Всегда текущая дата GMT сервера</option>
                                </select>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_headers_expires_ttl">Срок жизни <code>Expires</code> (в секундах):</label></th>
                            <td>
                                <input type="number" id="asbh_headers_expires_ttl" name="asbh_headers_expires_ttl" class="asb-input" style="width:140px;" min="0" max="31536000" value="<?php echo esc_attr((string) get_option('asbh_headers_expires_ttl', '3600')); ?>">
                                <span class="description">0 = текущая дата без кэширования; 3600 = +1 час; 86400 = +24 часа.</span>
                                <div style="margin-top:8px;">
                                    <label><input type="checkbox" name="asbh_headers_support_304" value="1" <?php checked(get_option('asbh_headers_support_304', '0'), '1'); ?>> Отвечать <code>304 Not Modified</code> по заголовку <code>If-Modified-Since</code></label>
                                </div>
                            </td>
                        </tr>
                    </table>
                </div>

                <!-- 5. WAF со списком основных правил в выноске -->
                <div class="asb-card">
                    <h3>5. Настройки WAF (Web Application Firewall)</h3>
                    <table class="asb-form-table">
                        <tr>
                            <th>Включить встроенный PHP WAF:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" name="asbh_waf_enabled" value="1" <?php checked(get_option('asbh_waf_enabled', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description">Проверяет URI, Query String, User-Agent и POST-поля. Авторизованные администраторы и IP из Белого списка автоматически исключаются.</span>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_waf_mode">Режим реакции WAF:</label></th>
                            <td>
                                <select id="asbh_waf_mode" name="asbh_waf_mode" class="asb-select">
                                    <option value="log" <?php selected(get_option('asbh_waf_mode', 'block'), 'log'); ?>>Только логировать (режим наблюдения)</option>
                                    <option value="block" <?php selected(get_option('asbh_waf_mode', 'block'), 'block'); ?>>Блокировать запрос (HTTP 403)</option>
                                    <option value="block_and_ban" <?php selected(get_option('asbh_waf_mode', 'block'), 'block_and_ban'); ?>>Блокировать 403 + автобан IP в ASB</option>
                                </select>
                            </td>
                        </tr>
                        <tr>
                            <th>Активные группы правил:</th>
                            <td>
                                <div class="asb-inline-options">
                                    <?php foreach ($waf_rules as $r) : ?>
                                        <label>
                                            <input type="checkbox" name="<?php echo esc_attr($r['option']); ?>" value="1" <?php checked(get_option($r['option'], '1'), '1'); ?>>
                                            <strong><?php echo esc_html($r['id']); ?></strong> — <?php echo esc_html($r['title']); ?>
                                        </label>
                                    <?php endforeach; ?>
                                </div>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_waf_whitelist_paths">Исключённые пути (префиксы URI):</label></th>
                            <td>
                                <textarea id="asbh_waf_whitelist_paths" name="asbh_waf_whitelist_paths" rows="3" class="simple-textarea"><?php echo esc_textarea((string) get_option('asbh_waf_whitelist_paths', "/wp-admin/\n/wp-login.php\n/wp-cron.php")); ?></textarea>
                                <p class="description">По одному префиксу на строку. Запросы на указанные пути не проверяются правилами WAF.</p>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="asbh_waf_custom_rules">Свои правила WAF:</label></th>
                            <td>
                                <?php
                                $custom_waf_raw    = (string) get_option('asbh_waf_custom_rules', '');
                                $parsed_custom_waf = self::parse_custom_waf_rules($custom_waf_raw);
                                $custom_waf_rules  = $parsed_custom_waf['rules'];
                                $builtin_sig_count = 0;
                                foreach ($waf_rules as $wr) {
                                    $builtin_sig_count += isset($wr['details']) ? count($wr['details']) : 1;
                                }
                                ?>
                                <div class="asb-waf-builder">
                                    <select id="asbh-custom-target" class="asb-select asb-select-sm" title="Область проверки">
                                        <option value="all">Все векторы (all)</option>
                                        <option value="uri">URI / путь (uri)</option>
                                        <option value="query">Параметры URL (query)</option>
                                        <option value="post">POST-данные (post)</option>
                                        <option value="ua">User-Agent (ua)</option>
                                    </select>
                                    <select id="asbh-custom-type" class="asb-select asb-select-sm" title="Тип совпадения">
                                        <option value="contains">Подстрока (contains)</option>
                                        <option value="regex">Regex (regex)</option>
                                    </select>
                                    <input type="text" id="asbh-custom-pattern" class="asb-input" placeholder="Шаблон (напр. /shell.php или sqlmap|nikto)">
                                    <input type="text" id="asbh-custom-desc" class="asb-input" placeholder="Пояснение (напр. Блокировка сканера)">
                                    <button type="button" id="asbh-custom-add-btn" class="asb-btn asb-btn-sm asb-btn-info">
                                        <span class="dashicons dashicons-plus-alt2"></span> Добавить
                                    </button>
                                </div>
                                <textarea id="asbh_waf_custom_rules" name="asbh_waf_custom_rules" rows="6" class="simple-textarea" style="font-family:monospace;margin-top:8px;" placeholder="# Формат: область | тип | шаблон | пояснение&#10;# Области: all, uri, query, post, ua | Типы: contains, regex&#10;uri | contains | /evil-shell.php | Блокировка подозрительного скрипта&#10;ua | regex | (sqlmap|nikto|acunetix|masscan) | Блокировка сканеров уязвимостей"><?php echo esc_textarea($custom_waf_raw); ?></textarea>
                                <p class="description">
                                    По одному правилу на строку (комментарии начинаются с <code>#</code>).
                                    Формат: <code>область | тип | шаблон | пояснение</code> (или просто подстрока — будет проверяться по всем векторам).
                                    Лимит — до 100 правил; синтаксис <code>regex</code> и защита от ReDoS проверяются автоматически при сохранении.
                                </p>

                                <!-- Быстрый тест правил WAF -->
                                <div class="asb-waf-tester">
                                    <strong>Проверить строку против всех правил WAF:</strong>
                                    <div class="asb-waf-builder" style="margin-top:6px;">
                                        <select id="asbh-waf-test-target" class="asb-select asb-select-sm">
                                            <option value="uri">URI</option>
                                            <option value="query">Query</option>
                                            <option value="post">POST</option>
                                            <option value="ua">User-Agent</option>
                                        </select>
                                        <input type="text" id="asbh-waf-test-sample" class="asb-input" style="flex:1;min-width:220px;" placeholder="Например: /?id=1' UNION SELECT 1,2-- или /evil-shell.php">
                                        <button type="button" id="asbh-waf-test-btn" class="asb-btn asb-btn-sm">
                                            <span class="dashicons dashicons-search"></span> Тестировать
                                        </button>
                                    </div>
                                    <div id="asbh-waf-test-result" style="margin-top:8px;"></div>
                                </div>
                            </td>
                        </tr>
                    </table>

                    <!-- Кнопка открытия полного справочника всех правил WAF в отдельном модальном окне -->
                    <div class="asb-toolbar" style="margin-top:16px;">
                        <div class="asb-toolbar-group">
                            <button type="button" id="asb-open-waf-rules-modal" class="asb-btn asb-btn-info">
                                <span class="dashicons dashicons-list-view"></span>
                                Открыть список всех правил WAF с пояснениями
                                <span class="asb-badge asb-badge-light" id="asb-waf-total-rules-badge" style="margin-left:6px;"><?php echo (int) ($builtin_sig_count + count($custom_waf_rules)); ?></span>
                            </button>
                        </div>
                        <div class="asb-toolbar-group">
                            <span class="description">Встроенных сигнатур: <strong><?php echo (int) $builtin_sig_count; ?></strong> (6 групп) &middot; Своих правил: <strong id="asb-waf-custom-count"><?php echo (int) count($custom_waf_rules); ?></strong></span>
                        </div>
                    </div>

                    <!-- Краткая выноска со списком основных групп правил WAF -->
                    <details class="asb-callout-details">
                        <summary>Краткая выноска основных групп правил WAF (6 групп сигнатур)</summary>
                        <div class="asb-callout-body">
                            <table class="asb-table asb-waf-rules-table">
                                <thead>
                                    <tr>
                                        <th>ID правила</th>
                                        <th>Категория</th>
                                        <th>Описание</th>
                                        <th>Основные сигнатуры</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    <?php foreach ($waf_rules as $r) : ?>
                                        <tr>
                                            <td><code><?php echo esc_html($r['id']); ?></code></td>
                                            <td><strong><?php echo esc_html($r['title']); ?></strong></td>
                                            <td><?php echo esc_html($r['description']); ?></td>
                                            <td><code><?php echo esc_html($r['signatures']); ?></code></td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    </details>

                    <div class="asb-toolbar" style="margin-top:16px;">
                        <div class="asb-toolbar-group">
                            <strong>Журнал срабатываний WAF</strong>
                            <span class="asb-badge asb-badge-info" id="asb-waf-log-count"><?php echo (int) $waf_log_count; ?></span>
                        </div>
                        <div class="asb-toolbar-group">
                            <button type="button" id="asb-waf-log-refresh" class="asb-btn asb-btn-sm"><span class="dashicons dashicons-update"></span> Обновить</button>
                            <button type="button" id="asb-waf-log-clear" class="asb-btn asb-btn-sm asb-btn-danger">Очистить журнал</button>
                        </div>
                    </div>
                    <div id="asb-waf-log-container">
                        <p class="description">Нажмите «Обновить», чтобы загрузить последние события WAF.</p>
                    </div>
                </div>

                <div class="asb-btn-group" style="margin-bottom:20px;">
                    <button type="submit" class="asb-btn asb-btn-primary">
                        <span class="dashicons dashicons-saved"></span> Сохранить настройки безопасности и WAF
                    </button>
                </div>
            </form>

            <!-- 6. Импорт / Экспорт настроек плагина -->
            <div class="asb-card">
                <h3>6. Импорт и экспорт настроек плагина (JSON)</h3>
                <p class="description" style="margin-bottom:14px;">
                    Экспортируйте все параметры ядра ASB, Email Blocker, TXT IP Logger и раздела Безопасность/WAF в один JSON-файл для переноса между сайтами или резервного копирования. При импорте применяются только проверенные ключи плагина из белого списка.
                </p>

                <div class="asb-import-export-grid">
                    <div class="asb-ie-box">
                        <h4>Экспорт настроек</h4>
                        <p class="description">По умолчанию секретные токены (Telegram Bot Token, Cloudflare API Key) исключаются из файла.</p>
                        <label style="display:block; margin:10px 0 12px;">
                            <input type="checkbox" id="asbh-export-secrets" value="1">
                            Включить секретные ключи и токены (Telegram / Cloudflare)
                        </label>
                        <button type="button" id="asbh-export-btn" class="asb-btn asb-btn-primary">
                            <span class="dashicons dashicons-download"></span> Скачать JSON настроек
                        </button>
                    </div>

                    <div class="asb-ie-box">
                        <h4>Импорт настроек</h4>
                        <p class="description">Выберите ранее сохранённый файл <code>.json</code> или вставьте его содержимое ниже:</p>
                        <div style="margin:10px 0;">
                            <input type="file" id="asbh-import-file" accept=".json,application/json">
                        </div>
                        <textarea id="asbh-import-json" rows="4" class="simple-textarea" placeholder='{"schema":"asb-settings-v1","options":{...}}'></textarea>
                        <div style="margin-top:10px;">
                            <button type="button" id="asbh-import-btn" class="asb-btn asb-btn-success">
                                <span class="dashicons dashicons-upload"></span> Импортировать настройки
                            </button>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Модальное окно: Полный список всех правил WAF с пояснениями -->
            <div id="asb-waf-rules-modal" class="asb-modal" role="dialog" aria-modal="true" aria-labelledby="asb-waf-modal-title">
                <div class="asb-modal-content asb-modal-wide">
                    <button type="button" class="asb-modal-close" id="asb-waf-modal-close" aria-label="Закрыть">&times;</button>
                    <h2 id="asb-waf-modal-title" style="margin-top:0;margin-bottom:6px;">Полный список всех правил WAF с пояснениями</h2>
                    <p class="description" style="margin-bottom:14px;">
                        Встроенные сигнатуры (6 категорий, <?php echo (int) $builtin_sig_count; ?> правил) и ваши пользовательские правила.
                        Авторизованные администраторы и IP из Белого списка всегда исключаются из проверок WAF.
                    </p>

                    <div class="asb-toolbar" style="margin-bottom:14px;">
                        <div class="asb-toolbar-group" style="flex:1;min-width:220px;">
                            <input type="search" id="asb-waf-modal-search" class="asb-input" style="width:100%;" placeholder="Поиск по ID, сигнатуре, категории или описанию...">
                        </div>
                        <div class="asb-toolbar-group asb-waf-filter-group">
                            <button type="button" class="asb-btn asb-btn-sm asb-btn-primary asb-waf-filter-btn" data-filter="all">Все</button>
                            <button type="button" class="asb-btn asb-btn-sm asb-waf-filter-btn" data-filter="builtin">Встроенные (<?php echo (int) $builtin_sig_count; ?>)</button>
                            <button type="button" class="asb-btn asb-btn-sm asb-waf-filter-btn" data-filter="custom">Свои (<span id="asb-waf-modal-custom-count"><?php echo (int) count($custom_waf_rules); ?></span>)</button>
                        </div>
                    </div>

                    <div class="asb-waf-modal-scroll">
                        <!-- Встроенные правила -->
                        <div class="asb-waf-modal-section" data-section="builtin">
                            <h3 style="margin:0 0 10px;">Встроенные правила WAF</h3>
                            <?php foreach ($waf_rules as $r) :
                                $is_enabled = get_option($r['option'], '1') === '1';
                                $sev_class  = ($r['severity'] === 'Критический') ? 'asb-badge-danger' : (($r['severity'] === 'Высокий') ? 'asb-badge-warning' : 'asb-badge-info');
                                ?>
                                <div class="asb-waf-group-card asb-waf-modal-item" data-rule-group="builtin" data-search="<?php echo esc_attr(strtolower($r['id'] . ' ' . $r['title'] . ' ' . $r['description'] . ' ' . $r['signatures'])); ?>">
                                    <div class="asb-waf-group-head">
                                        <div>
                                            <code><?php echo esc_html($r['id']); ?></code>
                                            <strong><?php echo esc_html($r['title']); ?></strong>
                                        </div>
                                        <div class="asb-waf-group-badges">
                                            <span class="asb-badge <?php echo esc_attr($sev_class); ?>">Риск: <?php echo esc_html($r['severity']); ?></span>
                                            <span class="asb-badge <?php echo $is_enabled ? 'asb-badge-success' : 'asb-badge-muted'; ?>"><?php echo $is_enabled ? 'Активно' : 'Выключено'; ?></span>
                                        </div>
                                    </div>
                                    <p class="asb-waf-group-desc">
                                        <?php echo esc_html($r['description']); ?>
                                        <span class="asb-waf-targets">Проверяемые векторы: <strong><?php echo esc_html($r['targets']); ?></strong></span>
                                    </p>
                                    <table class="asb-table asb-waf-rules-table">
                                        <thead>
                                            <tr>
                                                <th style="width:130px;">Код</th>
                                                <th style="width:240px;">Сигнатура / условие</th>
                                                <th>Пояснение (что именно блокируется)</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            <?php foreach ($r['details'] as $detail_row) : ?>
                                                <tr class="asb-waf-modal-item" data-rule-group="builtin" data-search="<?php echo esc_attr(strtolower($r['id'] . ' ' . $r['title'] . ' ' . $detail_row['code'] . ' ' . $detail_row['signature'] . ' ' . $detail_row['explanation'])); ?>">
                                                    <td><code><?php echo esc_html($detail_row['code']); ?></code></td>
                                                    <td><code><?php echo esc_html($detail_row['signature']); ?></code></td>
                                                    <td><?php echo esc_html($detail_row['explanation']); ?></td>
                                                </tr>
                                            <?php endforeach; ?>
                                        </tbody>
                                    </table>
                                </div>
                            <?php endforeach; ?>
                        </div>

                        <!-- Пользовательские правила -->
                        <div class="asb-waf-modal-section" data-section="custom" style="margin-top:18px;">
                            <h3 style="margin:0 0 10px;">Пользовательские правила WAF</h3>
                            <table class="asb-table asb-waf-rules-table">
                                <thead>
                                    <tr>
                                        <th style="width:135px;">ID</th>
                                        <th style="width:190px;">Область</th>
                                        <th style="width:165px;">Тип</th>
                                        <th style="width:220px;">Шаблон</th>
                                        <th>Пояснение</th>
                                    </tr>
                                </thead>
                                <tbody id="asb-waf-modal-custom-tbody">
                                    <?php echo $this->render_custom_rules_modal_rows($custom_waf_rules); ?>
                                </tbody>
                            </table>
                        </div>
                    </div>

                    <div class="asb-btn-group" style="margin-top:16px;justify-content:flex-end;">
                        <button type="button" class="asb-btn" id="asb-waf-modal-close-footer">Закрыть окно</button>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }
}

new ASB_Module_Hardening();
