<?php
/**
 * ASB Module: Simple TXT IP Logger (AES-256-CBC зашифрованный лог визитов без БД).
 *
 * Оптимизации рефакторинга:
 * - ключ и IV AES-256-CBC вычисляются один раз за запрос (вместо 5 000 вызовов hash() при чтении лога);
 * - полная обратная совместимость формата шифрования для уже существующих файлов visits.txt;
 * - ленивая инициализация директории логов и версионированная инициализация дефолтных опций;
 * - вынесенный скрипт админки js/asb-module-txt-logger.js без inline <script>.
 */

defined('ABSPATH') || exit;

if (!defined('STL_LOG_DIR')) {
    define('STL_LOG_DIR', WP_CONTENT_DIR . '/uploads/stl_logs');
}
if (!defined('STL_LOG_FILE')) {
    define('STL_LOG_FILE', STL_LOG_DIR . '/visits.txt');
}

class ASB_Module_Txt_Ip_Logger {

    private $opt_excluded   = 'stl_excluded_ips';
    private $opt_enabled    = 'stl_enabled';
    private $opt_skip_admin = 'stl_skip_admin';
    private $opt_max_mb     = 'stl_max_file_mb';
    private $opt_init_ver   = 'stl_module_init_ver';

    /** @var string Закешированный ключ шифрования */
    private $cipher_key;

    /** @var string Закешированный IV (16 байт) */
    private $cipher_iv;

    public function __construct() {
        $this->cipher_key = defined('SECURE_AUTH_KEY') ? SECURE_AUTH_KEY : 'default_stl_secret_key';
        $this->cipher_iv  = substr(hash('sha256', 'stl_iv_salt'), 0, 16);

        add_action('admin_init',            [$this, 'init_defaults']);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_admin_scripts']);

        // Логирование визитов
        add_action('init', [$this, 'log_visitor'], 20);

        // Встраивание вкладки и статуса в ASB
        add_action('asb_render_tab_buttons',  [$this, 'render_tab_button'], 20);
        add_action('asb_render_tab_contents', [$this, 'render_tab_content'], 20, 1);
        add_action('asb_render_status_items', [$this, 'render_status_item'], 20);

        // AJAX-обработчики
        add_action('wp_ajax_asb_stl_save_settings', [$this, 'ajax_save_settings']);
        add_action('wp_ajax_asb_stl_get_logs',      [$this, 'ajax_get_logs']);
        add_action('wp_ajax_asb_stl_clear_logs',    [$this, 'ajax_clear_logs']);
        add_action('wp_ajax_asb_stl_exclude_ip',    [$this, 'ajax_exclude_ip']);
        add_action('wp_ajax_asb_stl_export_logs',   [$this, 'ajax_export_logs']);
    }

    public function init_defaults() {
        $ver = defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1';
        if (get_option($this->opt_init_ver) === $ver) {
            return;
        }

        $defaults = [
            $this->opt_enabled    => '1',
            $this->opt_skip_admin => '0',
            $this->opt_excluded   => '',
            $this->opt_max_mb     => '0',
        ];
        foreach ($defaults as $key => $val) {
            if (get_option($key) === false) {
                add_option($key, $val);
            }
        }
        $this->ensure_log_directory();
        update_option($this->opt_init_ver, $ver);
    }

    public function enqueue_admin_scripts($hook) {
        if ($hook !== 'settings_page_advanced-security-blocker') {
            return;
        }
        $ver = defined('ASB_BLOCKER_VERSION') ? ASB_BLOCKER_VERSION : '2.4.1';
        wp_enqueue_script(
            'asb-module-txt-logger-js',
            ASB_PLUGIN_URL . 'js/asb-module-txt-logger.js',
            ['jquery', 'asb-admin-js'],
            $ver,
            true
        );
    }

    private function verify_admin_ajax($die_on_fail = false) {
        if (!current_user_can('manage_options')) {
            if ($die_on_fail) {
                wp_die('Недостаточно прав', 'Forbidden', ['response' => 403]);
            }
            wp_send_json_error(['message' => 'Нет прав']);
        }
        check_ajax_referer('asb_ajax_nonce', 'nonce');
    }

    public function ensure_log_directory() {
        if (!is_dir(STL_LOG_DIR)) {
            wp_mkdir_p(STL_LOG_DIR);
        }
        $htaccess = STL_LOG_DIR . '/.htaccess';
        if (!file_exists($htaccess)) {
            @file_put_contents($htaccess, "Order deny,allow\nDeny from all\n");
        }
        $index = STL_LOG_DIR . '/index.php';
        if (!file_exists($index)) {
            @file_put_contents($index, "<?php // Silence is golden.\n");
        }
        if (!file_exists(STL_LOG_FILE)) {
            @file_put_contents(STL_LOG_FILE, '');
        }
    }

    private function encrypt_line($data) {
        if (!function_exists('openssl_encrypt')) {
            return false;
        }
        return openssl_encrypt($data, 'AES-256-CBC', $this->cipher_key, 0, $this->cipher_iv);
    }

    private function decrypt_line($data) {
        if (!function_exists('openssl_decrypt')) {
            return false;
        }
        return openssl_decrypt($data, 'AES-256-CBC', $this->cipher_key, 0, $this->cipher_iv);
    }

    private function get_visitor_ip() {
        if (class_exists('ASB_IP_Helper')) {
            return ASB_IP_Helper::get_user_ip();
        }
        return $_SERVER['REMOTE_ADDR'] ?? 'Unknown';
    }

    public function log_visitor() {
        if (get_option($this->opt_enabled, '1') !== '1') {
            return;
        }
        if (wp_doing_ajax() || wp_doing_cron() || (defined('WP_CLI') && WP_CLI)) {
            return;
        }
        if (get_option($this->opt_skip_admin, '0') === '1' && is_admin()) {
            return;
        }

        $ip           = $this->get_visitor_ip();
        $excluded_raw = (string) get_option($this->opt_excluded, '');
        if ($excluded_raw !== '') {
            $excluded = ASB_IP_Helper::parse_lines($excluded_raw);
            if (in_array($ip, $excluded, true)) {
                return;
            }
        }

        if (!is_dir(STL_LOG_DIR)) {
            $this->ensure_log_directory();
        }

        $max_mb = intval(get_option($this->opt_max_mb, 0));
        if ($max_mb > 0 && file_exists(STL_LOG_FILE) && filesize(STL_LOG_FILE) > ($max_mb * 1024 * 1024)) {
            @rename(STL_LOG_FILE, STL_LOG_DIR . '/visits-' . wp_date('Ymd-His') . '.bak.txt');
            @file_put_contents(STL_LOG_FILE, '');
        }

        $time      = current_time('Y-m-d H:i:s');
        $ua        = isset($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])) : 'Unknown';
        $payload   = wp_json_encode(['time' => $time, 'ip' => $ip, 'ua' => $ua]);
        $encrypted = $this->encrypt_line($payload);

        if ($encrypted !== false && is_dir(STL_LOG_DIR)) {
            @file_put_contents(STL_LOG_FILE, $encrypted . PHP_EOL, FILE_APPEND | LOCK_EX);
        }
    }

    private function read_recent_entries($limit = 100, $search = '') {
        if (!file_exists(STL_LOG_FILE) || !is_readable(STL_LOG_FILE)) {
            return ['entries' => [], 'file_size' => 0, 'total_lines' => 0];
        }

        $file_size = (int) filesize(STL_LOG_FILE);
        if ($file_size === 0) {
            return ['entries' => [], 'file_size' => 0, 'total_lines' => 0];
        }

        $lines       = [];
        $total_lines = 0;

        try {
            $file = new SplFileObject(STL_LOG_FILE, 'r');
            $file->seek(PHP_INT_MAX);
            $total_lines = $file->key();

            $scan_window = ($search !== '') ? min(5000, $total_lines + 1) : min($limit + 50, $total_lines + 1);
            $start_line  = max(0, $total_lines - $scan_window);

            $file->seek($start_line);
            while (!$file->eof()) {
                $line = trim((string) $file->current());
                if ($line !== '') {
                    $lines[] = $line;
                }
                $file->next();
            }
        } catch (Exception $e) {
            $raw = @file(STL_LOG_FILE, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if (is_array($raw)) {
                $total_lines = count($raw);
                $lines       = array_slice($raw, -min(5000, $total_lines));
            }
        }

        $entries = [];
        $lines   = array_reverse($lines);
        $needle  = strtolower(trim((string) $search));

        foreach ($lines as $enc) {
            $dec = $this->decrypt_line($enc);
            if (!$dec) {
                continue;
            }
            $data = json_decode($dec, true);
            if (!is_array($data) || !isset($data['ip'])) {
                continue;
            }

            $time = (string) ($data['time'] ?? '');
            $ip   = (string) ($data['ip'] ?? '');
            $ua   = (string) ($data['ua'] ?? '');

            if ($needle !== '' && strpos(strtolower($time . ' ' . $ip . ' ' . $ua), $needle) === false) {
                continue;
            }

            $entries[] = ['time' => $time, 'ip' => $ip, 'ua' => $ua];
            if (count($entries) >= $limit) {
                break;
            }
        }

        return [
            'entries'     => $entries,
            'file_size'   => $file_size,
            'total_lines' => $total_lines,
        ];
    }

    /* ==========================================================
       AJAX-обработчики
    ========================================================== */

    public function ajax_save_settings() {
        $this->verify_admin_ajax();

        $enabled    = !empty($_POST['stl_enabled']) ? '1' : '0';
        $skip_admin = !empty($_POST['stl_skip_admin']) ? '1' : '0';
        $max_mb     = max(0, min(500, intval($_POST['stl_max_file_mb'] ?? 0)));
        $excluded   = sanitize_textarea_field(wp_unslash($_POST['stl_excluded_ips'] ?? ''));

        $arr = array_values(array_unique(ASB_IP_Helper::parse_lines($excluded)));

        update_option($this->opt_enabled,    $enabled);
        update_option($this->opt_skip_admin, $skip_admin);
        update_option($this->opt_max_mb,     (string) $max_mb);
        update_option($this->opt_excluded,   implode("\n", $arr));

        wp_send_json_success(['message' => 'Настройки TXT-логгера сохранены']);
    }

    public function ajax_get_logs() {
        $this->verify_admin_ajax();

        $limit  = intval($_POST['limit'] ?? 100);
        $limit  = in_array($limit, [50, 100, 250, 500, 1000], true) ? $limit : 100;
        $search = sanitize_text_field(wp_unslash($_POST['search'] ?? ''));
        $res    = $this->read_recent_entries($limit, $search);

        ob_start();
        if (empty($res['entries'])) {
            echo '<div class="asb-alert asb-alert-info" style="margin-bottom:0;">Записи не найдены или лог пуст.</div>';
        } else {
            ?>
            <div class="asb-table-responsive">
                <table class="asb-table">
                    <thead>
                        <tr>
                            <th style="width:155px;">Время</th>
                            <th style="width:165px;">IP-адрес</th>
                            <th>User-Agent</th>
                            <th style="width:270px;">Действия ASB</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($res['entries'] as $row) :
                            $ip_esc = esc_attr($row['ip']);
                            $ua_str = (string) $row['ua'];
                        ?>
                            <tr>
                                <td><?php echo esc_html($row['time']); ?></td>
                                <td><span class="asb-ip-code"><?php echo esc_html($row['ip']); ?></span></td>
                                <td title="<?php echo esc_attr($ua_str); ?>" style="word-break:break-word;max-width:440px;">
                                    <?php echo esc_html(strlen($ua_str) > 110 ? substr($ua_str, 0, 110) . '...' : $ua_str); ?>
                                </td>
                                <td>
                                    <div class="asb-btn-group">
                                        <button type="button" class="asb-btn asb-btn-sm asb-btn-danger asb-quick-block" data-ip="<?php echo $ip_esc; ?>" data-reason="Блокировка из TXT-лога визитов">Заблокировать</button>
                                        <button type="button" class="asb-btn asb-btn-sm asb-btn-whitelist asb-quick-whitelist" data-ip="<?php echo $ip_esc; ?>">+ Белый</button>
                                        <button type="button" class="asb-btn asb-btn-sm asb-stl-exclude-btn" data-ip="<?php echo $ip_esc; ?>" title="Не логировать этот IP">Скрыть</button>
                                    </div>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <?php
        }
        $html = ob_get_clean();

        wp_send_json_success([
            'html'        => $html,
            'shown'       => count($res['entries']),
            'total_lines' => (int) $res['total_lines'],
            'file_size'   => size_format($res['file_size']),
        ]);
    }

    public function ajax_clear_logs() {
        $this->verify_admin_ajax();
        if (file_exists(STL_LOG_FILE)) {
            @file_put_contents(STL_LOG_FILE, '', LOCK_EX);
        }
        wp_send_json_success(['message' => 'Файл зашифрованных логов очищен']);
    }

    public function ajax_exclude_ip() {
        $this->verify_admin_ajax();

        $ip = sanitize_text_field(wp_unslash($_POST['ip'] ?? ''));
        if ($ip === '') {
            wp_send_json_error(['message' => 'Пустой IP']);
        }

        $arr = ASB_IP_Helper::parse_lines((string) get_option($this->opt_excluded, ''));
        if (!in_array($ip, $arr, true)) {
            $arr[] = $ip;
            update_option($this->opt_excluded, implode("\n", $arr));
        }

        wp_send_json_success([
            'message'  => "IP {$ip} добавлен в исключения TXT-логгера",
            'excluded' => implode("\n", $arr),
        ]);
    }

    public function ajax_export_logs() {
        $this->verify_admin_ajax(true);

        $format = ($_GET['format'] ?? 'txt') === 'csv' ? 'csv' : 'txt';
        $search = sanitize_text_field(wp_unslash($_GET['search'] ?? ''));
        $limit  = max(50, min(5000, intval($_GET['limit'] ?? 1000)));
        $res    = $this->read_recent_entries($limit, $search);

        $filename = 'asb-visit-logs-' . wp_date('Y-m-d_His') . '.' . $format;
        nocache_headers();
        header('Content-Disposition: attachment; filename="' . $filename . '"');

        if ($format === 'csv') {
            header('Content-Type: text/csv; charset=utf-8');
            echo "\xEF\xBB\xBF";
            $out = fopen('php://output', 'w');
            fputcsv($out, ['Время', 'IP-адрес', 'User-Agent'], ';');
            foreach ($res['entries'] as $r) {
                fputcsv($out, [$r['time'], $r['ip'], $r['ua']], ';');
            }
            fclose($out);
        } else {
            header('Content-Type: text/plain; charset=utf-8');
            foreach ($res['entries'] as $r) {
                echo "{$r['time']}\t{$r['ip']}\t{$r['ua']}\n";
            }
        }
        exit;
    }

    /* ==========================================================
       Отрисовка вкладки в панели ASB (без inline <script>)
    ========================================================== */

    public function render_tab_button() {
        echo '<button type="button" class="asb-tab-btn" data-tab="tab-txt-logger"><span class="dashicons dashicons-visibility"></span> Логи IP (TXT)</button>';
    }

    public function render_status_item() {
        $enabled = get_option($this->opt_enabled, '1') === '1';
        $size    = file_exists(STL_LOG_FILE) ? size_format((int) filesize(STL_LOG_FILE)) : '0 B';
        echo '<li><span>TXT IP-логгер (AES-256)</span> ' . ($enabled
            ? '<span class="asb-badge asb-badge-success">Активен (' . esc_html($size) . ')</span>'
            : '<span class="asb-badge asb-badge-muted">Выкл</span>') . '</li>';
    }

    public function render_tab_content($asb) {
        $excluded_ips = (string) get_option($this->opt_excluded, '');
        $current_ip   = $this->get_visitor_ip();
        $file_size    = file_exists(STL_LOG_FILE) ? size_format((int) filesize(STL_LOG_FILE)) : '0 B';
        ?>
        <div id="tab-txt-logger" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Зашифрованный журнал визитов (Simple TXT IP Logger)</h2>
                <div class="asb-btn-group">
                    <span class="asb-badge asb-badge-info">Размер файла: <strong id="asb-stl-file-size"><?php echo esc_html($file_size); ?></strong></span>
                    <span class="asb-badge asb-badge-muted">Строк в файле: <strong id="asb-stl-total-lines">—</strong></span>
                </div>
            </div>

            <div class="asb-alert asb-alert-info">
                Данные хранятся без нагрузки на MySQL в зашифрованном файле <code><?php echo esc_html(STL_LOG_FILE); ?></code> (AES-256-CBC). Прямо из таблицы визитов можно заблокировать IP или добавить его в Белый список ASB.
            </div>

            <div class="asb-card">
                <h3>Настройки логирования и исключения</h3>
                <form method="post" id="asb-stl-settings-form">
                    <table class="asb-form-table">
                        <tr>
                            <th>Включить запись визитов:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="stl_enabled" name="stl_enabled" value="1" <?php checked(get_option($this->opt_enabled, '1'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Не логировать переходы в /wp-admin/:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="stl_skip_admin" name="stl_skip_admin" value="1" <?php checked(get_option($this->opt_skip_admin, '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="stl_max_file_mb">Авто-ротация файла (МБ, 0 = без лимита):</label></th>
                            <td>
                                <input type="number" id="stl_max_file_mb" name="stl_max_file_mb" class="asb-input" min="0" max="500" value="<?php echo esc_attr(get_option($this->opt_max_mb, '0')); ?>">
                                <p class="description">При превышении размера текущий файл архивируется с датой и начинается новый.</p>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="stl_excluded_ips">Исключения IP (не логировать):</label></th>
                            <td>
                                <textarea name="stl_excluded_ips" id="stl_excluded_ips" rows="4" class="simple-textarea" placeholder="127.0.0.1&#10;<?php echo esc_attr($current_ip); ?>"><?php echo esc_textarea($excluded_ips); ?></textarea>
                                <p class="description">По одному IPv4/IPv6 адресу на строку.</p>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:14px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить настройки</button>
                        <button type="button" id="asb-stl-add-my-ip" class="asb-btn"><span class="dashicons dashicons-plus-alt2"></span> Подставить мой IP (<?php echo esc_html($current_ip); ?>)</button>
                    </div>
                </form>
            </div>

            <div class="asb-card">
                <div class="asb-toolbar">
                    <div class="asb-toolbar-group">
                        <input type="text" id="asb-stl-search" class="asb-input" placeholder="Поиск по IP, User-Agent, дате...">
                        <select id="asb-stl-limit" class="asb-select">
                            <option value="50">Последние 50</option>
                            <option value="100" selected>Последние 100</option>
                            <option value="250">Последние 250</option>
                            <option value="500">Последние 500</option>
                            <option value="1000">Последние 1000</option>
                        </select>
                        <button type="button" id="asb-stl-refresh-btn" class="asb-btn asb-btn-sm asb-btn-primary"><span class="dashicons dashicons-update"></span> Обновить</button>
                    </div>
                    <div class="asb-toolbar-group">
                        <button type="button" class="asb-btn asb-btn-sm asb-stl-export-btn" data-format="txt"><span class="dashicons dashicons-download"></span> TXT</button>
                        <button type="button" class="asb-btn asb-btn-sm asb-stl-export-btn" data-format="csv"><span class="dashicons dashicons-download"></span> CSV</button>
                        <button type="button" id="asb-stl-clear-btn" class="asb-btn asb-btn-sm asb-btn-danger">Очистить лог</button>
                    </div>
                </div>

                <div id="asb-stl-table-container">
                    <p><span class="asb-spinner"></span> Нажмите «Обновить» или откройте вкладку для загрузки логов...</p>
                </div>
            </div>
        </div>
        <?php
    }
}

new ASB_Module_Txt_Ip_Logger();
