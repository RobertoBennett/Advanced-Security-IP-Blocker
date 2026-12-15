<?php
/**
 * ASB WP-CLI Commands (`wp asb ...`).
 *
 * Исправлен баг повторной инстанциации главного класса (который ранее дублировал
 * регистрацию всех 42 хуков WordPress): используется Singleton get_instance().
 */

defined('ABSPATH') || exit;

if (defined('WP_CLI') && WP_CLI) {
    class ASB_CLI_Command {

        public function block($args, $assoc) {
            if (empty($args[0])) {
                WP_CLI::error('Укажите IP, CIDR или ASN.');
            }
            $target = $args[0];
            $ok     = Advanced_Security_Blocker::get_instance()->block_ip_address($target, 'cli', 0);
            if ($ok) {
                WP_CLI::success("IP/ASN {$target} заблокирован.");
            } else {
                WP_CLI::error("Некорректная запись: {$target}");
            }
        }

        public function unblock($args, $assoc) {
            if (empty($args[0])) {
                WP_CLI::error('Укажите IP, CIDR или ASN.');
            }
            $target = $args[0];
            Advanced_Security_Blocker::get_instance()->unblock_ip_address($target, 'CLI-разблокировка');
            WP_CLI::success("IP {$target} разблокирован.");
        }

        public function list($args, $assoc) {
            $ips = Advanced_Security_Blocker::get_instance()->get_current_ips();
            WP_CLI::log("Заблокированные IP:\n" . $ips);
        }

        public function whitelist($args, $assoc) {
            $wl = Advanced_Security_Blocker::get_instance()->get_whitelist_ips();
            WP_CLI::log("Белый список:\n" . implode("\n", $wl));
        }

        public function update_lists($args, $assoc) {
            $res = Advanced_Security_Blocker::get_instance()->process_myipms_update(null, null, true);
            if ($res === true) {
                WP_CLI::success('Внешние чёрные списки обновлены.');
            } else {
                WP_CLI::error((string) $res);
            }
        }

        public function daily_report($args, $assoc) {
            $res = Advanced_Security_Blocker::get_instance()->send_daily_telegram_report(true);
            if (!empty($res['ok'])) {
                WP_CLI::success('Ежедневный отчёт отправлен в Telegram.');
            } else {
                WP_CLI::error($res['error'] ?? 'Ошибка отправки');
            }
        }
    }
}
