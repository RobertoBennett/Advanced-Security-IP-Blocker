<?php
/**
 * ASB Database Layer.
 *
 * Управляет таблицами попыток входа и истории разблокировок.
 * Использует версионирование схемы (asb_db_version) — ноль лишних SQL-запросов
 * на обычных загрузках админки, и согласованные временные метки WP.
 */

defined('ABSPATH') || exit;

class ASB_Database {

    const DB_VERSION_OPTION = 'asb_db_version';
    const DB_SCHEMA_VERSION = '2.4.1';

    /**
     * Имя таблицы попыток входа.
     *
     * @return string
     */
    public function get_attempts_table() {
        global $wpdb;
        return $wpdb->prefix . 'security_login_attempts';
    }

    /**
     * Имя таблицы истории разблокировок.
     *
     * @return string
     */
    public function get_unblock_table() {
        global $wpdb;
        return $wpdb->prefix . 'security_unblock_history';
    }

    /**
     * Вычисляет локальную дату/время WordPress со смещением в минутах (в прошлое).
     * Устраняет рассинхронизацию между MySQL NOW() и WP current_time('mysql').
     *
     * @param int $minutes
     * @return string Y-m-d H:i:s
     */
    public function get_cutoff_datetime($minutes) {
        $now_ts = (int) current_time('timestamp');
        return gmdate('Y-m-d H:i:s', $now_ts - (max(0, (int) $minutes) * 60));
    }

    /**
     * Создаёт таблицу попыток входа.
     */
    public function create_login_attempts_table() {
        global $wpdb;
        $table   = $this->get_attempts_table();
        $charset = $wpdb->get_charset_collate();

        $sql = "CREATE TABLE IF NOT EXISTS {$table} (
            id mediumint(9) NOT NULL AUTO_INCREMENT,
            ip_address varchar(45) NOT NULL,
            username varchar(60) NOT NULL,
            attempt_time datetime DEFAULT CURRENT_TIMESTAMP NOT NULL,
            user_agent text,
            blocked tinyint(1) DEFAULT 0,
            PRIMARY KEY (id),
            KEY ip_address (ip_address),
            KEY attempt_time (attempt_time),
            KEY blocked (blocked),
            KEY ip_blocked_time (ip_address, blocked, attempt_time)
        ) {$charset};";

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta($sql);
    }

    /**
     * Создаёт таблицу истории разблокировок.
     */
    public function create_unblock_history_table() {
        global $wpdb;
        $table   = $this->get_unblock_table();
        $charset = $wpdb->get_charset_collate();

        $sql = "CREATE TABLE IF NOT EXISTS {$table} (
            id mediumint(9) NOT NULL AUTO_INCREMENT,
            ip_address varchar(45) NOT NULL,
            unblock_time datetime DEFAULT CURRENT_TIMESTAMP NOT NULL,
            unblock_reason text,
            unblocked_by varchar(100) DEFAULT 'admin',
            PRIMARY KEY (id),
            KEY ip_address (ip_address),
            KEY unblock_time (unblock_time)
        ) {$charset};";

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta($sql);
    }

    /**
     * Гарантирует наличие таблиц только при первом запуске или смене версии схемы.
     */
    public function maybe_upgrade_schema() {
        if (get_option(self::DB_VERSION_OPTION) === self::DB_SCHEMA_VERSION) {
            return;
        }
        $this->create_login_attempts_table();
        $this->create_unblock_history_table();
        update_option(self::DB_VERSION_OPTION, self::DB_SCHEMA_VERSION);
    }

    /**
     * Проверяет физическое существование таблицы (для вкладки «Статус»).
     *
     * @param string $table_name
     * @return bool
     */
    public function table_exists($table_name) {
        global $wpdb;
        return $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table_name)) === $table_name;
    }

    /**
     * Записывает неудачную попытку входа.
     *
     * @param string $ip
     * @param string $username
     * @param string $user_agent
     */
    public function record_failed_attempt($ip, $username, $user_agent) {
        global $wpdb;
        $wpdb->insert(
            $this->get_attempts_table(),
            [
                'ip_address'   => $ip,
                'username'     => sanitize_user((string) $username),
                'user_agent'   => sanitize_text_field((string) $user_agent),
                'attempt_time' => current_time('mysql'),
                'blocked'      => 0,
            ],
            ['%s', '%s', '%s', '%s', '%d']
        );
    }

    /**
     * Подсчитывает количество попыток с IP за указанное окно (в минутах).
     *
     * @param string $ip
     * @param int    $window_minutes
     * @return int
     */
    public function count_recent_attempts($ip, $window_minutes) {
        global $wpdb;
        $table  = $this->get_attempts_table();
        $cutoff = $this->get_cutoff_datetime($window_minutes);

        return (int) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$table} WHERE ip_address = %s AND attempt_time > %s",
            $ip,
            $cutoff
        ));
    }

    /**
     * Отмечает все записи IP как заблокированные или разблокированные.
     *
     * @param string $ip
     * @param int    $blocked 1 или 0
     */
    public function set_ip_blocked_flag($ip, $blocked) {
        global $wpdb;
        $where = ['ip_address' => $ip];
        if ((int) $blocked === 0) {
            $where['blocked'] = 1;
        }
        $wpdb->update($this->get_attempts_table(), ['blocked' => (int) $blocked], $where);
    }

    /**
     * Возвращает активную временную блокировку IP в пределах $duration_minutes.
     *
     * @param string $ip
     * @param int    $duration_minutes
     * @return object|null
     */
    public function get_active_temp_block($ip, $duration_minutes) {
        global $wpdb;
        $table  = $this->get_attempts_table();
        $cutoff = $this->get_cutoff_datetime($duration_minutes);

        return $wpdb->get_row($wpdb->prepare(
            "SELECT ip_address, attempt_time FROM {$table}
             WHERE ip_address = %s AND blocked = 1 AND attempt_time > %s
             ORDER BY attempt_time DESC
             LIMIT 1",
            $ip,
            $cutoff
        ));
    }

    /**
     * Проверяет, есть ли активный флаг blocked=1 для IP.
     *
     * @param string $ip
     * @return bool
     */
    public function has_blocked_attempt($ip) {
        global $wpdb;
        $table = $this->get_attempts_table();
        return (int) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$table} WHERE ip_address = %s AND blocked = 1",
            $ip
        )) > 0;
    }

    /**
     * Возвращает список всех временно заблокированных IP в пределах $duration_minutes.
     *
     * @param int $duration_minutes
     * @return array
     */
    public function get_active_temp_blocks($duration_minutes) {
        global $wpdb;
        $table  = $this->get_attempts_table();
        $cutoff = $this->get_cutoff_datetime($duration_minutes);

        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ip_address, MAX(attempt_time) AS last_attempt
             FROM {$table}
             WHERE blocked = 1 AND attempt_time > %s
             GROUP BY ip_address",
            $cutoff
        ));

        return is_array($rows) ? $rows : [];
    }

    /**
     * Возвращает карту последних известных User-Agent по IP (совместимо с ONLY_FULL_GROUP_BY).
     *
     * @param int $limit
     * @return array<string, string>
     */
    public function get_latest_user_agents_map($limit = 500) {
        global $wpdb;
        $table = $this->get_attempts_table();
        $rows  = $wpdb->get_results($wpdb->prepare(
            "SELECT ip_address, user_agent
             FROM {$table}
             WHERE user_agent IS NOT NULL AND user_agent != ''
             ORDER BY id DESC
             LIMIT %d",
            max(1, (int) $limit)
        ));

        $map = [];
        if (is_array($rows)) {
            foreach ($rows as $row) {
                $ip = (string) ($row->ip_address ?? '');
                if ($ip !== '' && !isset($map[$ip])) {
                    $map[$ip] = (string) $row->user_agent;
                }
            }
        }
        return $map;
    }

    /**
     * Записывает событие разблокировки в историю.
     *
     * @param string $ip
     * @param string $reason
     * @param string $by
     */
    public function record_unblock($ip, $reason, $by) {
        global $wpdb;
        $wpdb->insert(
            $this->get_unblock_table(),
            [
                'ip_address'     => $ip,
                'unblock_time'   => current_time('mysql'),
                'unblock_reason' => $reason,
                'unblocked_by'   => $by,
            ],
            ['%s', '%s', '%s', '%s']
        );
    }

    /**
     * Возвращает статистику попыток входа за последние 24 часа.
     *
     * @return array
     */
    public function get_login_attempts_stats() {
        global $wpdb;
        $table  = $this->get_attempts_table();
        $cutoff = $this->get_cutoff_datetime(1440); // 24 часа

        // Один агрегирующий запрос вместо двух отдельных COUNT(*)
        $summary = $wpdb->get_row($wpdb->prepare(
            "SELECT COUNT(*) AS total_attempts,
                    COUNT(DISTINCT CASE WHEN blocked = 1 THEN ip_address END) AS blocked_ips,
                    COUNT(DISTINCT ip_address) AS unique_ips
             FROM {$table}
             WHERE attempt_time > %s",
            $cutoff
        ));

        $top = $wpdb->get_results($wpdb->prepare(
            "SELECT ip_address, COUNT(*) AS attempts, MAX(blocked) AS is_blocked
             FROM {$table}
             WHERE attempt_time > %s
             GROUP BY ip_address
             ORDER BY attempts DESC
             LIMIT 10",
            $cutoff
        ));

        $recent = $wpdb->get_results(
            "SELECT ip_address, username, attempt_time, blocked, user_agent
             FROM {$table}
             ORDER BY attempt_time DESC
             LIMIT 20"
        );

        if (is_array($recent)) {
            foreach ($recent as $row) {
                $row->attempt_time_fmt = wp_date('d.m.Y H:i:s', strtotime($row->attempt_time));
            }
        }

        return [
            'total_attempts'  => $summary ? (int) $summary->total_attempts : 0,
            'blocked_ips'     => $summary ? (int) $summary->blocked_ips : 0,
            'unique_ips'      => $summary ? (int) $summary->unique_ips : 0,
            'top_ips'         => is_array($top) ? $top : [],
            'recent_attempts' => is_array($recent) ? $recent : [],
        ];
    }

    /**
     * Возвращает историю разблокировок.
     *
     * @param int $limit
     * @return array
     */
    public function get_unblock_history($limit = 20) {
        global $wpdb;
        $table = $this->get_unblock_table();
        $rows  = $wpdb->get_results($wpdb->prepare(
            "SELECT * FROM {$table} ORDER BY unblock_time DESC LIMIT %d",
            (int) $limit
        ));
        return is_array($rows) ? $rows : [];
    }

    /**
     * Возвращает историю попыток входа для конкретного IP.
     *
     * @param string $ip
     * @param int    $limit
     * @return array
     */
    public function get_ip_history($ip, $limit = 15) {
        global $wpdb;
        $table = $this->get_attempts_table();
        $rows  = $wpdb->get_results($wpdb->prepare(
            "SELECT username, attempt_time, user_agent, blocked
             FROM {$table}
             WHERE ip_address = %s
             ORDER BY attempt_time DESC
             LIMIT %d",
            $ip,
            (int) $limit
        ));
        return is_array($rows) ? $rows : [];
    }

    /**
     * Удаляет записи попыток входа старше указанного количества дней.
     *
     * @param int $days
     * @return int|false Количество удалённых строк.
     */
    public function cleanup_old_attempts($days = 30) {
        global $wpdb;
        $table  = $this->get_attempts_table();
        $cutoff = $this->get_cutoff_datetime((int) $days * 1440);
        return $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE attempt_time < %s", $cutoff));
    }

    /**
     * Полное удаление таблиц (при uninstall).
     */
    public static function drop_tables() {
        global $wpdb;
        foreach ([
            $wpdb->prefix . 'security_login_attempts',
            $wpdb->prefix . 'security_unblock_history',
        ] as $tbl) {
            $wpdb->query("DROP TABLE IF EXISTS {$tbl}");
        }
        delete_option(self::DB_VERSION_OPTION);
    }
}
