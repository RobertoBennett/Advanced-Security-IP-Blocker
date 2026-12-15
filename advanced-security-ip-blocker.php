<?php
/**
 * Plugin Name: Advanced Security IP Blocker
 * Description: Продвинутая система безопасности: блокировка IP/CIDR/ASN, защита wp-login.php и xmlrpc.php, блокировка опасных файлов и ботов, гео-блокировка, интеграция с внешними черными списками (Myip.ms, Blocklist.de, Spamhaus, FireHOL и др.), Fail2Ban, Redis, Cloudflare, Аналитика, Telegram-отчеты и REST API.
 * Plugin URI: https://github.com/RobertoBennett/IP-Blocker-Manager
 * Version: 2.4.1
 * Author: Robert Bennett
 * Text Domain: ip-blocker-manager
 * Requires PHP: 7.4
 */

defined('ABSPATH') || exit;

if (!defined('ASB_BLOCKER_VERSION')) {
    define('ASB_BLOCKER_VERSION', '2.4.1');
}

if (!defined('ASB_PLUGIN_FILE')) {
    define('ASB_PLUGIN_FILE', __FILE__);
}

if (!defined('ASB_PLUGIN_DIR')) {
    define('ASB_PLUGIN_DIR', plugin_dir_path(__FILE__));
}

if (!defined('ASB_PLUGIN_URL')) {
    define('ASB_PLUGIN_URL', plugin_dir_url(__FILE__));
}

/**
 * Подключение основных классов ядра плагина.
 */
$asb_core_files = [
    'includes/class-asb-ip-helper.php',
    'includes/class-asb-http-client.php',
    'includes/class-asb-cache-handler.php',
    'includes/class-asb-database.php',
    'includes/class-asb-htaccess-manager.php',
    'includes/class-asb-analytics.php',
    'includes/class-asb-integrations.php',
    'includes/class-asb-external-lists.php',
    'includes/class-asb-ajax-handler.php',
    'includes/class-asb-rest-api.php',
    'includes/class-asb-plugin.php',
    'includes/class-asb-cli-command.php',
];

foreach ($asb_core_files as $asb_core_file) {
    require_once ASB_PLUGIN_DIR . $asb_core_file;
}

/**
 * Инициализация главного экземпляра плагина (Singleton).
 */
Advanced_Security_Blocker::get_instance();

/**
 * Регистрация WP-CLI команд (только при запуске из CLI).
 */
if (defined('WP_CLI') && WP_CLI && class_exists('ASB_CLI_Command')) {
    WP_CLI::add_command('asb', 'ASB_CLI_Command');
}

/**
 * Автоматическая загрузка независимых модулей из /modules/.
 */
(static function () {
    $modules_dir = ASB_PLUGIN_DIR . 'modules';
    if (!is_dir($modules_dir)) {
        return;
    }

    $module_files = glob($modules_dir . '/module-*.php');
    if (empty($module_files) && function_exists('scandir')) {
        $module_files = [];
        $entries      = @scandir($modules_dir);
        if (is_array($entries)) {
            foreach ($entries as $entry) {
                if (strpos($entry, 'module-') === 0 && substr($entry, -4) === '.php') {
                    $module_files[] = $modules_dir . '/' . $entry;
                }
            }
        }
    }

    if (!empty($module_files)) {
        sort($module_files);
        foreach ($module_files as $module_file) {
            require_once $module_file;
        }
    }
})();
