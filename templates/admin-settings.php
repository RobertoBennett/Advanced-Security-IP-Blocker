<?php
/**
 * Template: Main Admin Settings Page (Modern Zero-Reload Tabbed Panel).
 *
 * @var Advanced_Security_Blocker $asb
 * @var string                    $current_ips
 * @var string                    $current_whitelist
 * @var string                    $current_files
 * @var string                    $current_bots
 * @var string                    $current_user_ip
 * @var array                     $current_prot
 * @var array                     $login_stats
 * @var array                     $unblock_history
 * @var array                     $kpis
 * @var array                     $sources_catalog
 * @var string[]                  $enabled_sources
 * @var array                     $source_stats
 * @var int                       $blocked_per_page
 * @var bool                      $redis_connected
 */

defined('ABSPATH') || exit;

$htaccess_mgr = $asb->htaccess();
$db_mgr       = $asb->db();
$int_mgr      = $asb->integrations();
?>
<div class="wrap asb-wrap">
    <!-- Шапка панели -->
    <div class="asb-header">
        <div class="asb-header-brand">
            <div class="asb-header-icon">
                <span class="dashicons dashicons-shield-alt"></span>
            </div>
            <div class="asb-header-title">
                <h1>
                    Advanced Security IP Blocker
                    <span class="asb-version-badge">v<?php echo esc_html(ASB_BLOCKER_VERSION); ?></span>
                </h1>
                <p class="asb-header-subtitle">Ваш текущий IP: <strong><?php echo esc_html($current_user_ip); ?></strong> &middot; Все вкладки и сохранения работают без перезагрузки страницы</p>
            </div>
        </div>
        <div class="asb-header-kpis">
            <div class="asb-kpi-pill">
                <span class="asb-kpi-val" id="asb-kpi-blocked"><?php echo (int) $kpis['total_blocked']; ?></span>
                <span class="asb-kpi-lbl">Локальных блоков</span>
            </div>
            <div class="asb-kpi-pill">
                <span class="asb-kpi-val" id="asb-kpi-external"><?php echo (int) $kpis['external_count']; ?></span>
                <span class="asb-kpi-lbl">Внешние списки</span>
            </div>
            <div class="asb-kpi-pill">
                <span class="asb-kpi-val" id="asb-kpi-attacks"><?php echo (int) $kpis['attacks_24h']; ?></span>
                <span class="asb-kpi-lbl">Попыток за 24ч</span>
            </div>
            <div class="asb-kpi-pill">
                <span class="asb-kpi-val" id="asb-kpi-whitelist"><?php echo (int) $kpis['whitelist_count']; ?></span>
                <span class="asb-kpi-lbl">Белый список</span>
            </div>
        </div>
    </div>

    <!-- Вкладки -->
    <div class="asb-tabs-wrapper">
        <div class="asb-tab-nav" role="tablist">
            <button type="button" class="asb-tab-btn active" data-tab="tab-ip-blocking"><span class="dashicons dashicons-lock"></span> Блокировка IP</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-login-protection"><span class="dashicons dashicons-admin-network"></span> Вход / XML-RPC</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-file-protection"><span class="dashicons dashicons-media-code"></span> Файлы</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-bot-protection"><span class="dashicons dashicons-filter"></span> Боты</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-brute-force"><span class="dashicons dashicons-warning"></span> Брутфорс</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-myipms"><span class="dashicons dashicons-cloud"></span> Внешние списки IP</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-manage-blocks"><span class="dashicons dashicons-list-view"></span> База блокировок</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-whitelist"><span class="dashicons dashicons-yes-alt"></span> Белый список</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-analytics"><span class="dashicons dashicons-chart-area"></span> Аналитика</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-cloudflare"><span class="dashicons dashicons-admin-site-alt3"></span> Cloudflare</button>
            <button type="button" class="asb-tab-btn" data-tab="tab-telegram"><span class="dashicons dashicons-format-chat"></span> Telegram</button>
            <?php do_action('asb_render_tab_buttons'); ?>
            <button type="button" class="asb-tab-btn" data-tab="tab-status"><span class="dashicons dashicons-info"></span> Статус</button>
        </div>

        <!-- 1. Блокировка IP (.htaccess) -->
        <div id="tab-ip-blocking" class="asb-tab-content active">
            <div class="asb-tab-header">
                <h2>Блокировка IP-адресов / CIDR / ASN в .htaccess</h2>
            </div>
            <div class="asb-alert asb-alert-info">
                Поддерживаются <strong>IPv4</strong>, <strong>IPv6</strong>, подсети <strong>CIDR</strong> (например, <code>192.168.1.0/24</code>, <code>2001:db8::/32</code>) и номера <strong>ASN</strong> (например, <code>AS15169</code>). Дубликаты удаляются автоматически.
            </div>
            <div class="asb-card">
                <form method="post" class="asb-ajax-form" data-section="ip_blocker">
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="ip_addresses">Заблокированные IP / ASN:</label></th>
                            <td>
                                <div class="ip-blocker-textarea-wrapper">
                                    <div class="ip-blocker-line-numbers"></div>
                                    <textarea name="ip_addresses" id="ip_addresses" rows="14" class="large-text code" placeholder="192.168.0.1&#10;192.168.1.0/24&#10;AS15169"><?php echo esc_textarea($current_ips); ?></textarea>
                                </div>
                                <p class="description">По одной записи на строку.</p>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить IP-правила</button>
                    </div>
                </form>
            </div>
            <div class="asb-operation-log asb-tab-log" style="display:none;"></div>
        </div>

        <!-- 2. Защита wp-login / xmlrpc -->
        <div id="tab-login-protection" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Ограничение доступа к wp-login.php и xmlrpc.php</h2>
            </div>
            <div class="asb-alert asb-alert-warning">
                <strong>Внимание!</strong> Обязательно добавьте свой текущий IP (<code><?php echo esc_html($current_user_ip); ?></code>) в список разрешённых, иначе доступ к форме входа будет закрыт.
            </div>
            <div class="asb-card">
                <form method="post" class="asb-ajax-form" data-section="login_protection">
                    <table class="asb-form-table">
                        <tr>
                            <th>Защищать wp-login.php:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="protect_wp_login" name="protect_wp_login" value="1" <?php checked($current_prot['wp_login']); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Закрыть страницу входа для всех IP, кроме указанных ниже</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Защищать xmlrpc.php:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="protect_xmlrpc" name="protect_xmlrpc" value="1" <?php checked($current_prot['xmlrpc']); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Защита XML-RPC интерфейса от брутфорса и DDoS</span>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="login_whitelist_ips">Разрешённые IP / CIDR / ASN:</label></th>
                            <td>
                                <div class="ip-blocker-textarea-wrapper">
                                    <div class="ip-blocker-line-numbers"></div>
                                    <textarea name="login_whitelist_ips" id="login_whitelist_ips" rows="10" class="large-text code" placeholder="<?php echo esc_attr($current_user_ip); ?>"><?php echo esc_textarea($current_whitelist); ?></textarea>
                                </div>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить защиту</button>
                        <button type="button" class="asb-btn" onclick="addCurrentIP('login_whitelist_ips');"><span class="dashicons dashicons-plus-alt2"></span> Добавить мой IP</button>
                    </div>
                </form>
            </div>
            <div class="asb-operation-log asb-tab-log" style="display:none;"></div>
        </div>

        <!-- 3. Блокировка опасных файлов -->
        <div id="tab-file-protection" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Блокировка доступа к опасным файлам</h2>
            </div>
            <div class="asb-card">
                <form method="post" class="asb-ajax-form" data-section="file_protection">
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="dangerous_files">Файлы и маски:</label></th>
                            <td>
                                <textarea name="dangerous_files" id="dangerous_files" rows="12" class="simple-textarea" placeholder="wp-config.php&#10;*.log&#10;*.bak&#10;*.sql"><?php echo esc_textarea($current_files); ?></textarea>
                                <p class="description">По одному файлу или маске на строку. Поддерживаются маски вроде <code>*.log</code>, <code>*.bak</code>, <code>*.sql</code>.</p>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Обновить правила файлов</button>
                    </div>
                </form>
            </div>
            <div class="asb-operation-log asb-tab-log" style="display:none;"></div>
        </div>

        <!-- 4. Защита от ботов -->
        <div id="tab-bot-protection" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Блокировка вредоносных ботов по User-Agent</h2>
            </div>
            <div class="asb-card">
                <form method="post" class="asb-ajax-form" data-section="bot_protection">
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="blocked_bots">Список User-Agent (через |):</label></th>
                            <td>
                                <textarea name="blocked_bots" id="blocked_bots" rows="10" class="simple-textarea" placeholder="SemrushBot|AhrefsBot|MJ12bot|DotBot"><?php echo esc_textarea($current_bots); ?></textarea>
                                <p class="description">Разделяйте сигнатуры символом <code>|</code>. Регистр не учитывается.</p>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить настройки ботов</button>
                    </div>
                </form>
            </div>
            <div class="asb-operation-log asb-tab-log" style="display:none;"></div>
        </div>

        <!-- 5. Брутфорс-защита -->
        <div id="tab-brute-force" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Брутфорс-защита и мониторинг попыток входа</h2>
                <div class="asb-btn-group">
                    <label style="font-size:13px;"><input type="checkbox" id="auto-refresh-stats" checked> Автообновление (30с)</label>
                    <button type="button" id="manual-refresh-stats" class="asb-btn asb-btn-sm asb-btn-primary">Обновить сейчас</button>
                    <span id="last-updated" style="font-size:12px;color:#64748b;">Обновлено: <?php echo esc_html(current_time('H:i:s')); ?></span>
                </div>
            </div>

            <div class="asb-stats-grid">
                <div class="asb-stat-card">
                    <div class="asb-stat-number" id="stat-total-attempts"><?php echo (int) $login_stats['total_attempts']; ?></div>
                    <div class="asb-stat-label">Неудачных попыток за 24 ч</div>
                </div>
                <div class="asb-stat-card">
                    <div class="asb-stat-number danger" id="stat-blocked-ips"><?php echo (int) $login_stats['blocked_ips']; ?></div>
                    <div class="asb-stat-label">Заблокировано IP за 24 ч</div>
                </div>
            </div>

            <div class="asb-card">
                <h3>Параметры защиты от перебора паролей</h3>
                <form method="post" class="asb-ajax-form" data-section="brute_force">
                    <table class="asb-form-table">
                        <tr>
                            <th>Включить брутфорс-защиту:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="brute_force_enabled" name="brute_force_enabled" value="1" <?php checked(get_option('asb_brute_force_enabled')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Блокировать доступ ко всему сайту:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="site_wide_blocking" name="site_wide_blocking" value="1" <?php checked(get_option('asb_site_wide_blocking', '1')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <p class="description">Если выключено, доступ закрывается только к <code>wp-login.php</code>, <code>xmlrpc.php</code> и <code>/wp-admin/</code>.</p>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="max_attempts">Максимум попыток:</label></th>
                            <td><input type="number" class="asb-input" id="max_attempts" name="max_attempts" min="1" max="50" value="<?php echo esc_attr(get_option('asb_max_attempts', 5)); ?>"></td>
                        </tr>
                        <tr>
                            <th><label for="time_window">Временное окно (мин):</label></th>
                            <td><input type="number" class="asb-input" id="time_window" name="time_window" min="1" max="1440" value="<?php echo esc_attr(get_option('asb_time_window', 15)); ?>"></td>
                        </tr>
                        <tr>
                            <th><label for="block_duration">Длительность блокировки (мин, 0 = постоянно):</label></th>
                            <td><input type="number" class="asb-input" id="block_duration" name="block_duration" min="0" max="10080" value="<?php echo esc_attr(get_option('asb_block_duration', 60)); ?>"></td>
                        </tr>
                        <tr>
                            <th>Автоматически добавлять в .htaccess:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="auto_add_to_htaccess" name="auto_add_to_htaccess" value="1" <?php checked(get_option('asb_auto_add_to_htaccess')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Email-уведомления:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="email_notifications" name="email_notifications" value="1" <?php checked(get_option('asb_email_notifications')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Fail2Ban-логирование:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="fail2ban_enabled" name="fail2ban_enabled" value="1" <?php checked(get_option('asb_fail2ban_enabled')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Проверка репутации IP (IPQualityScore):</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="external_blacklist" name="external_blacklist" value="1" <?php checked(get_option('asb_external_blacklist')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="geo_block_countries">Гео-блокировка стран (ISO через запятую):</label></th>
                            <td><input type="text" class="asb-input regular-text" id="geo_block_countries" name="geo_block_countries" value="<?php echo esc_attr(get_option('asb_geo_block_countries', '')); ?>" placeholder="CN,IR,KP"></td>
                        </tr>
                        <tr>
                            <th>Rate-limit для Nginx (30 req/s):</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="rate_limit_enabled" name="rate_limit_enabled" value="1" <?php checked(get_option('asb_rate_limit_enabled')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить настройки</button>
                        <button type="button" id="asb-cleanup-attempts-btn" class="asb-btn asb-btn-danger">Очистить записи старше 30 дней</button>
                    </div>
                </form>
            </div>

            <div class="asb-card">
                <h3>Топ активных IP за 24 часа</h3>
                <div class="asb-table-responsive">
                    <table class="asb-table">
                        <thead><tr><th>IP</th><th>Местоположение</th><th>Тип атаки</th><th>Попыток</th><th>Статус</th><th>Быстрые действия</th></tr></thead>
                        <tbody id="top-ips-body">
                            <?php if (empty($login_stats['top_ips'])) : ?>
                                <tr><td colspan="6">Нет данных за последние 24 часа</td></tr>
                            <?php else : ?>
                                <?php foreach ($login_stats['top_ips'] as $ip) :
                                    $top_loc   = trim((string) ($ip->location ?? ''));
                                    $top_label = (string) ($ip->attack_label ?? ($ip->is_blocked ? 'Брутфорс входа' : 'Неудачный вход'));
                                    $top_badge = (string) ($ip->attack_badge ?? ($ip->is_blocked ? 'asb-badge-danger' : 'asb-badge-warning'));
                                ?>
                                    <tr>
                                        <td><span class="asb-ip-code"><?php echo esc_html($ip->ip_address); ?></span></td>
                                        <td class="asb-loc-cell"><?php echo $top_loc !== '' ? esc_html($top_loc) : '<span class="asb-muted">—</span>'; ?></td>
                                        <td><span class="asb-badge <?php echo esc_attr($top_badge); ?>"><?php echo esc_html($top_label); ?></span></td>
                                        <td><strong><?php echo (int) $ip->attempts; ?></strong></td>
                                        <td><?php echo $ip->is_blocked ? '<span class="asb-badge asb-badge-danger">Заблокирован</span>' : '<span class="asb-badge asb-badge-success">Активен</span>'; ?></td>
                                        <td>
                                            <div class="asb-btn-group">
                                                <button type="button" class="asb-btn asb-btn-sm asb-btn-whitelist asb-quick-whitelist" data-ip="<?php echo esc_attr($ip->ip_address); ?>">+ В белый список</button>
                                                <?php if (!$ip->is_blocked) : ?>
                                                    <button type="button" class="asb-btn asb-btn-sm asb-btn-danger asb-quick-block" data-ip="<?php echo esc_attr($ip->ip_address); ?>">Заблокировать</button>
                                                <?php endif; ?>
                                            </div>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="asb-card">
                <h3>Последние попытки входа</h3>
                <div class="asb-table-responsive">
                    <table class="asb-table">
                        <thead><tr><th>Время</th><th>IP</th><th>Местоположение</th><th>Логин</th><th>Тип атаки</th><th>Статус</th><th>User-Agent</th><th>Действие</th></tr></thead>
                        <tbody id="recent-attempts-body">
                            <?php if (empty($login_stats['recent_attempts'])) : ?>
                                <tr><td colspan="8">Нет записей</td></tr>
                            <?php else : ?>
                                <?php foreach ($login_stats['recent_attempts'] as $a) :
                                    $ua_str    = (string) ($a->user_agent ?? '');
                                    $rec_loc   = trim((string) ($a->location ?? ''));
                                    $rec_label = (string) ($a->attack_label ?? ($a->blocked ? 'Брутфорс входа' : 'Неудачный вход'));
                                    $rec_badge = (string) ($a->attack_badge ?? ($a->blocked ? 'asb-badge-danger' : 'asb-badge-warning'));
                                ?>
                                    <tr>
                                        <td><?php echo esc_html($a->attempt_time_fmt ?? $a->attempt_time); ?></td>
                                        <td><span class="asb-ip-code"><?php echo esc_html($a->ip_address); ?></span></td>
                                        <td class="asb-loc-cell"><?php echo $rec_loc !== '' ? esc_html($rec_loc) : '<span class="asb-muted">—</span>'; ?></td>
                                        <td><?php echo esc_html($a->username); ?></td>
                                        <td><span class="asb-badge <?php echo esc_attr($rec_badge); ?>"><?php echo esc_html($rec_label); ?></span></td>
                                        <td><?php echo $a->blocked ? '<span class="asb-badge asb-badge-danger">Заблокирован</span>' : '<span class="asb-badge asb-badge-warning">Неудачный вход</span>'; ?></td>
                                        <td class="asb-ua-cell" title="<?php echo esc_attr($ua_str); ?>"><?php echo esc_html(strlen($ua_str) > 50 ? substr($ua_str, 0, 50) . '...' : $ua_str); ?></td>
                                        <td><button type="button" class="asb-btn asb-btn-sm asb-btn-whitelist asb-quick-whitelist" data-ip="<?php echo esc_attr($a->ip_address); ?>">+ В белый список</button></td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- 6. Внешние списки IP -->
        <div id="tab-myipms" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Внешние чёрные списки (Myip.ms и дополнительные источники)</h2>
                <div class="asb-btn-group">
                    <span class="asb-badge asb-badge-info">Загружено IP: <strong id="asb-ext-total-count"><?php echo (int) get_option('asb_myipms_last_count', 0); ?></strong></span>
                    <span class="asb-badge asb-badge-muted">Обновлено: <strong id="asb-ext-last-update"><?php echo esc_html(get_option('asb_myipms_last_update', 'Никогда')); ?></strong></span>
                </div>
            </div>

            <div class="asb-alert asb-alert-info">
                Вы можете выбирать нужные источники <strong>по одному</strong> или <strong>сразу все</strong>. Локальные/приватные подсети и адреса из вашего <strong>Белого списка</strong> автоматически исключаются при каждом обновлении. Хук WP-Cron: <code>asb_myipms_update_event</code> (след. запуск: <strong id="asb-ext-next-cron"><?php echo esc_html($asb->get_formatted_next_cron(ASB_External_Lists::CRON_HOOK)); ?></strong>).
            </div>

            <form method="post" class="asb-ajax-form" data-section="myipms">
                <div class="asb-card">
                    <h3>Основные параметры автообновления</h3>
                    <table class="asb-form-table">
                        <tr>
                            <th>Включить автообновление списков:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="myipms_enabled" name="myipms_enabled" value="1" <?php checked(get_option('asb_myipms_enabled'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Режим блокировки:</th>
                            <td>
                                <label style="display:block;margin-bottom:8px;">
                                    <input type="radio" name="myipms_mode" value="htaccess" <?php checked(get_option('asb_myipms_mode', 'htaccess'), 'htaccess'); ?>>
                                    <strong>.htaccess (Apache)</strong> — мгновенная блокировка до запуска PHP. Подходит при небольшом числе списков.
                                </label>
                                <label style="display:block;">
                                    <input type="radio" name="myipms_mode" value="wp" <?php checked(get_option('asb_myipms_mode', 'htaccess'), 'wp'); ?>>
                                    <strong>WP Blocking (PHP, O(log N) поиск)</strong> — рекомендуется при выборе сразу нескольких крупных источников, не раздувает <code>.htaccess</code> и не нагружает RAM.
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="myipms_schedule">Частота обновления (CRON):</label></th>
                            <td>
                                <select name="myipms_schedule" id="myipms_schedule" class="asb-select">
                                    <option value="hourly" <?php selected(get_option('asb_myipms_schedule', 'hourly'), 'hourly'); ?>>Ежечасно</option>
                                    <option value="twicedaily" <?php selected(get_option('asb_myipms_schedule', 'hourly'), 'twicedaily'); ?>>Дважды в день (каждые 12 ч)</option>
                                    <option value="daily" <?php selected(get_option('asb_myipms_schedule', 'hourly'), 'daily'); ?>>Ежедневно</option>
                                </select>
                            </td>
                        </tr>
                    </table>
                </div>

                <div class="asb-card">
                    <div class="asb-tab-header" style="margin-bottom:10px;">
                        <h3 style="margin:0;">Выбор источников подозрительных IP (<?php echo count($sources_catalog); ?> баз)</h3>
                        <div class="asb-btn-group">
                            <button type="button" id="asb-sources-select-all" class="asb-btn asb-btn-sm">Выбрать все</button>
                            <button type="button" id="asb-sources-select-rec" class="asb-btn asb-btn-sm asb-btn-whitelist">Рекомендуемые</button>
                            <button type="button" id="asb-sources-deselect-all" class="asb-btn asb-btn-sm">Снять все</button>
                        </div>
                    </div>

                    <div class="asb-sources-grid">
                        <?php foreach ($sources_catalog as $skey => $smeta) :
                            $is_checked = in_array($skey, $enabled_sources, true);
                            $st         = $source_stats[$skey] ?? ['count' => 0, 'updated' => 'Никогда', 'status' => ''];
                        ?>
                            <div class="asb-source-card <?php echo $is_checked ? 'selected' : ''; ?>" data-source="<?php echo esc_attr($skey); ?>">
                                <div class="asb-source-top">
                                    <input type="checkbox"
                                           class="asb-source-checkbox"
                                           name="blacklist_sources[]"
                                           value="<?php echo esc_attr($skey); ?>"
                                           data-recommended="<?php echo $smeta['recommended'] ? '1' : '0'; ?>"
                                           <?php checked($is_checked); ?>>
                                    <div>
                                        <div class="asb-source-title">
                                            <?php echo esc_html($smeta['name']); ?>
                                            <span class="asb-badge asb-badge-muted"><?php echo esc_html($smeta['type_badge']); ?></span>
                                        </div>
                                        <p class="asb-source-desc"><?php echo esc_html($smeta['description']); ?></p>
                                    </div>
                                </div>
                                <div class="asb-source-footer">
                                    <span><strong class="asb-source-count"><?php echo (int) ($st['count'] ?? 0); ?> IP</strong> &middot; <span class="asb-source-updated"><?php echo esc_html($st['updated'] ?? 'Никогда'); ?></span></span>
                                    <button type="button" class="asb-btn asb-btn-sm asb-update-single-source" data-source="<?php echo esc_attr($skey); ?>">Обновить</button>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>

                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить настройки</button>
                        <button type="button" id="force_update_myipms" class="asb-btn asb-btn-success"><span class="dashicons dashicons-update"></span> Обновить все выбранные сейчас</button>
                        <button type="button" id="asb-clear-external-btn" class="asb-btn asb-btn-danger">Очистить правила внешних списков</button>
                    </div>
                </div>
            </form>

            <div class="asb-operation-log asb-tab-log" style="display:none;"></div>
        </div>

        <!-- 7. Управление базой заблокированных IP + Выгрузка -->
        <div id="tab-manage-blocks" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>База заблокированных IP-адресов</h2>
            </div>

            <div class="asb-card">
                <h3><span class="dashicons dashicons-download"></span> Выгрузка базы заблокированных IP</h3>
                <div class="asb-export-bar">
                    <label for="asb-export-scope" style="font-weight:600;font-size:13px;">Что выгрузить:</label>
                    <select id="asb-export-scope" class="asb-select">
                        <option value="all_local">Все локальные (Временные + WP + .htaccess)</option>
                        <option value="all_with_external">Локальные + Внешние чёрные списки</option>
                        <option value="wp_only">Только постоянные (WordPress)</option>
                        <option value="htaccess_only">Только из .htaccess</option>
                        <option value="external_only">Только внешние чёрные списки</option>
                    </select>
                    <label for="asb-export-format" style="font-weight:600;font-size:13px;">Формат:</label>
                    <select id="asb-export-format" class="asb-select">
                        <option value="txt">TXT (список IP)</option>
                        <option value="csv">CSV (таблица для Excel)</option>
                        <option value="json">JSON (структурированный)</option>
                        <option value="htaccess">Apache (.htaccess Deny from)</option>
                        <option value="nginx">Nginx (deny ...;)</option>
                    </select>
                    <button type="button" id="asb-export-btn" class="asb-btn asb-btn-primary">
                        <span class="dashicons dashicons-download"></span> Скачать базу
                    </button>
                </div>
            </div>

            <div class="asb-card">
                <div class="asb-tab-header" style="margin-bottom:12px;">
                    <h3 style="margin:0;">Список заблокированных IP</h3>
                    <form method="get" id="ip-search-form" class="asb-btn-group">
                        <input type="text" id="ip-search" name="s" class="asb-input" placeholder="Поиск по IP, типу атаки, стране, User-Agent...">
                        <button type="submit" class="asb-btn asb-btn-sm asb-btn-primary">Поиск</button>
                        <button type="button" id="asb-ip-search-reset" class="asb-btn asb-btn-sm">Сброс</button>
                    </form>
                </div>
                <div id="blocked-ips-table-container">
                    <?php echo $asb->render_blocked_ips_table_html('', 1, $blocked_per_page); ?>
                </div>
            </div>

            <div class="asb-card">
                <h3>Ручная массовая блокировка IP / CIDR / ASN (уровень WordPress)</h3>
                <form method="post" id="asb_manual_block_form">
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="manual_block_ip">IP / CIDR / ASN:</label></th>
                            <td>
                                <textarea name="manual_block_ip" id="manual_block_ip" rows="4" class="simple-textarea" placeholder="192.168.0.1&#10;192.168.0.0/24&#10;AS15169"></textarea>
                                <p class="description">По одному в строке или через запятую.</p>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="block_reason">Причина:</label></th>
                            <td><input type="text" name="block_reason" id="block_reason" class="asb-input regular-text" placeholder="Спам / Сканирование"></td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:12px;">
                        <button type="submit" id="asb_start_block_btn" class="asb-btn asb-btn-primary">Заблокировать список</button>
                    </div>
                </form>
                <div id="asb-progress-wrapper">
                    <div><strong>Прогресс:</strong> <span id="asb-progress-text">0%</span></div>
                    <div class="asb-progress-container"><div class="asb-progress-bar" id="asb-progress-bar"></div></div>
                    <div id="asb-process-log"></div>
                </div>
            </div>

            <div class="asb-card">
                <h3>История разблокировок (последние 20)</h3>
                <?php if (empty($unblock_history)) : ?>
                    <p style="color:#64748b;margin:0;">История разблокировок пока пуста.</p>
                <?php else : ?>
                    <div class="asb-table-responsive">
                        <table class="asb-table">
                            <thead><tr><th>IP</th><th>Время</th><th>Причина</th><th>Кем</th></tr></thead>
                            <tbody>
                                <?php foreach ($unblock_history as $u) : ?>
                                    <tr>
                                        <td><span class="asb-ip-code"><?php echo esc_html($u->ip_address); ?></span></td>
                                        <td><?php echo esc_html(wp_date('d.m.Y H:i:s', strtotime($u->unblock_time))); ?></td>
                                        <td><?php echo esc_html($u->unblock_reason); ?></td>
                                        <td><?php echo esc_html($u->unblocked_by); ?></td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>
        </div>

        <!-- 8. Белый список -->
        <div id="tab-whitelist" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Белый список IP (доверенные адреса)</h2>
            </div>
            <div class="asb-alert asb-alert-success">
                IP-адреса, CIDR-подсети и ASN из белого списка никогда не блокируются защитой от брутфорса, гео-блокировкой и внешними чёрными списками.
            </div>
            <div class="asb-card">
                <h3>Добавить в белый список</h3>
                <form method="post" id="asb-whitelist-add-form">
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="whitelist_ip">IP / CIDR / ASN:</label></th>
                            <td>
                                <textarea name="whitelist_ip" id="whitelist_ip" rows="3" class="simple-textarea" placeholder="192.168.0.1 или 10.0.0.0/24 или AS15169"></textarea>
                                <p class="description">Можно указать сразу несколько адресов (по одному на строку или через запятую).</p>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="whitelist_reason">Примечание:</label></th>
                            <td><input type="text" name="whitelist_reason" id="whitelist_reason" class="asb-input regular-text" placeholder="Офис / Администратор"></td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:14px;">
                        <button type="submit" class="asb-btn asb-btn-success"><span class="dashicons dashicons-yes"></span> Добавить в белый список</button>
                        <button type="button" id="asb-whitelist-fill-my-ip" class="asb-btn"><span class="dashicons dashicons-admin-users"></span> Подставить мой IP (<?php echo esc_html($current_user_ip); ?>)</button>
                    </div>
                </form>
            </div>

            <div class="asb-card">
                <div class="asb-tab-header" style="margin-bottom:12px;">
                    <h3 style="margin:0;">Управление белым списком</h3>
                    <div class="asb-btn-group">
                        <input type="text" id="whitelist-search-input" class="asb-input" placeholder="Поиск IP...">
                        <button type="button" id="whitelist-search-btn" class="asb-btn asb-btn-sm asb-btn-primary">Поиск</button>
                        <button type="button" id="whitelist-reset-btn" class="asb-btn asb-btn-sm">Сброс</button>
                    </div>
                </div>
                <div id="whitelist-ajax-container">
                    <p><span class="asb-spinner"></span> Загрузка списка...</p>
                </div>
            </div>
        </div>

        <!-- 9. Встроенная Аналитика атак -->
        <div id="tab-analytics" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Аналитика атак (последние 30 дней)</h2>
                <button type="button" id="asb-refresh-analytics-btn" class="asb-btn asb-btn-sm asb-btn-primary"><span class="dashicons dashicons-update"></span> Обновить графики</button>
            </div>
            <div class="asb-stats-grid">
                <div class="asb-stat-card">
                    <div class="asb-stat-number" id="asb-an-total">0</div>
                    <div class="asb-stat-label">Всего событий в журнале</div>
                </div>
                <div class="asb-stat-card">
                    <div class="asb-stat-number danger" id="asb-an-blocked">0</div>
                    <div class="asb-stat-label">Активных блокировок IP</div>
                </div>
                <div class="asb-stat-card">
                    <div class="asb-stat-number success" id="asb-an-unique">0</div>
                    <div class="asb-stat-label">Уникальных атакующих IP</div>
                </div>
            </div>
            <div class="asb-charts-grid">
                <div class="asb-card">
                    <h3>Динамика атак за 30 дней</h3>
                    <div class="asb-chart-wrapper"><canvas id="asb-tab-time-chart"></canvas></div>
                </div>
                <div class="asb-card">
                    <h3>Распределение по типам угроз</h3>
                    <div class="asb-chart-wrapper"><canvas id="asb-tab-type-chart"></canvas></div>
                </div>
            </div>
            <div class="asb-card">
                <h3>Детальная таблица по типам атак</h3>
                <div class="asb-table-responsive">
                    <table class="asb-table">
                        <thead><tr><th>Тип атаки</th><th>Количество</th><th>Доля</th></tr></thead>
                        <tbody id="asb-an-details-body"><tr><td colspan="3">Загрузка...</td></tr></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- 10. Cloudflare -->
        <div id="tab-cloudflare" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Интеграция с Cloudflare Firewall</h2>
                <div id="asb-cf-status-badge">
                    <?php echo $int_mgr->is_cloudflare_configured()
                        ? '<span class="asb-badge asb-badge-success">Настроено</span>'
                        : '<span class="asb-badge asb-badge-warning">Не настроено</span>'; ?>
                </div>
            </div>
            <div class="asb-card">
                <form method="post" class="asb-ajax-form" data-section="cloudflare">
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="cf_email_in">Cloudflare Email:</label></th>
                            <td><input type="email" id="cf_email_in" name="<?php echo esc_attr(ASB_Integrations::CF_EMAIL_KEY); ?>" value="<?php echo esc_attr(get_option(ASB_Integrations::CF_EMAIL_KEY, '')); ?>" class="asb-input regular-text"></td>
                        </tr>
                        <tr>
                            <th><label for="cf_api_in">Global API Key:</label></th>
                            <td><input type="password" id="cf_api_in" name="<?php echo esc_attr(ASB_Integrations::CF_API_KEY); ?>" value="<?php echo esc_attr(get_option(ASB_Integrations::CF_API_KEY, '')); ?>" class="asb-input regular-text"></td>
                        </tr>
                        <tr>
                            <th><label for="cf_zone_in">Zone ID:</label></th>
                            <td><input type="text" id="cf_zone_in" name="<?php echo esc_attr(ASB_Integrations::CF_ZONE_ID); ?>" value="<?php echo esc_attr(get_option(ASB_Integrations::CF_ZONE_ID, '')); ?>" class="asb-input regular-text"></td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить Cloudflare</button>
                    </div>
                </form>
            </div>
        </div>

        <!-- 11. Telegram -->
        <div id="tab-telegram" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Telegram-уведомления и ежедневная сводка атак</h2>
            </div>
            <div class="asb-alert asb-alert-info">
                Хук WP-Cron для ежедневного отчёта: <code>asb_daily_telegram_report_event</code> &middot;
                Следующая отправка: <strong id="asb-tg-next-report"><?php echo esc_html($asb->get_formatted_next_cron('asb_daily_telegram_report_event')); ?></strong> &middot;
                Последний отчёт: <strong id="asb-tg-last-report"><?php echo esc_html(get_option('asb_telegram_last_report', 'Никогда')); ?></strong>
            </div>
            <div class="asb-card">
                <form method="post" class="asb-ajax-form" data-section="telegram">
                    <table class="asb-form-table">
                        <tr>
                            <th><label for="telegram_token">Bot Token:</label></th>
                            <td><input type="text" id="telegram_token" name="telegram_token" class="asb-input regular-text" value="<?php echo esc_attr(get_option('asb_telegram_token', '')); ?>" placeholder="123456:ABC-DEF..."></td>
                        </tr>
                        <tr>
                            <th><label for="telegram_chat_id">Chat ID:</label></th>
                            <td><input type="text" id="telegram_chat_id" name="telegram_chat_id" class="asb-input regular-text" value="<?php echo esc_attr(get_option('asb_telegram_chat_id', '')); ?>" placeholder="-1001234567890"></td>
                        </tr>
                        <tr>
                            <th>Мгновенные уведомления о блокировках:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="telegram_instant_alerts" name="telegram_instant_alerts" value="1" <?php checked(get_option('asb_telegram_instant_alerts', '1'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Присылать сообщение при блокировке (брутфорс, WAF, гео-блок, чёрные списки, перебор логинов) с меткой типа атаки, хештегом, местоположением (GeoIP) и User-Agent</span>
                            </td>
                        </tr>
                        <tr>
                            <th>Ежедневный отчёт со статистикой атак:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="telegram_daily_report" name="telegram_daily_report" value="1" <?php checked(get_option('asb_telegram_daily_report', '0'), '1'); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Отправлять сводку за 24 часа: количество атак, типы угроз, топ-5 IP и состояние базы</span>
                            </td>
                        </tr>
                        <tr>
                            <th><label for="telegram_report_time">Время отправки отчёта (время сайта):</label></th>
                            <td>
                                <input type="time" id="telegram_report_time" name="telegram_report_time" class="asb-input" value="<?php echo esc_attr(get_option('asb_telegram_report_time', '09:00')); ?>">
                                <p class="description">Текущее время на сайте: <strong><?php echo esc_html(wp_date('H:i (T)')); ?></strong></p>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:16px;">
                        <button type="submit" class="asb-btn asb-btn-primary"><span class="dashicons dashicons-saved"></span> Сохранить настройки Telegram</button>
                        <button type="button" id="asb-telegram-test-btn" class="asb-btn"><span class="dashicons dashicons-email-alt"></span> Тестовое сообщение</button>
                        <button type="button" id="asb-telegram-daily-now-btn" class="asb-btn asb-btn-success"><span class="dashicons dashicons-chart-bar"></span> Отправить отчёт сейчас</button>
                    </div>
                </form>
            </div>
        </div>

        <?php do_action('asb_render_tab_contents', $asb); ?>

        <!-- 12. Статус системы -->
        <div id="tab-status" class="asb-tab-content">
            <div class="asb-tab-header">
                <h2>Статус системы безопасности и кеширование</h2>
            </div>
            <div class="asb-card">
                <h3>Настройки кеша и Redis</h3>
                <form method="post" class="asb-ajax-form" data-section="cache">
                    <table class="asb-form-table">
                        <tr>
                            <th>Авто-очистка кеша:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="clear_cache_enabled" name="clear_cache_enabled" value="1" <?php checked(get_option('asb_clear_cache_enabled', '1')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                            </td>
                        </tr>
                        <tr>
                            <th>Общий Redis-блоклист:</th>
                            <td>
                                <label class="asb-switch">
                                    <input type="checkbox" id="redis_shared" name="redis_shared" value="1" <?php checked(get_option('asb_redis_shared_blocklist')); ?>>
                                    <span class="asb-slider"></span>
                                </label>
                                <span class="description" style="margin-left:10px;">Статус Redis: <?php echo $redis_connected ? '<strong style="color:#16a34a;">Подключён</strong>' : '<strong style="color:#64748b;">Не подключён</strong>'; ?></span>
                            </td>
                        </tr>
                    </table>
                    <div class="asb-btn-group" style="margin-top:14px;">
                        <button type="submit" class="asb-btn asb-btn-primary">Сохранить настройки кеша</button>
                        <button type="button" class="asb-btn asb-status-action-btn" data-op="backup">Создать бекап .htaccess</button>
                        <button type="button" class="asb-btn asb-status-action-btn" data-op="clear_cache">Очистить весь кеш</button>
                        <button type="button" class="asb-btn asb-status-action-btn" data-op="generate_nginx">Создать nginx-фрагмент</button>
                    </div>
                </form>
            </div>

            <div class="asb-card-grid-2">
                <div class="asb-card">
                    <h3>Компоненты и права доступа</h3>
                    <ul class="asb-status-list">
                        <li><span>Файл .htaccess</span> <?php echo is_writable($htaccess_mgr->get_htaccess_path()) ? '<span class="asb-badge asb-badge-success">Записываем</span>' : '<span class="asb-badge asb-badge-danger">Нет доступа</span>'; ?></li>
                        <li><span>Каталог бекапов</span> <?php echo is_writable($htaccess_mgr->get_backup_dir()) ? '<span class="asb-badge asb-badge-success">Доступен</span>' : '<span class="asb-badge asb-badge-danger">Недоступен</span>'; ?></li>
                        <li><span>Каталог кеша</span> <?php echo is_writable($htaccess_mgr->get_cache_dir()) ? '<span class="asb-badge asb-badge-success">Доступен</span>' : '<span class="asb-badge asb-badge-danger">Недоступен</span>'; ?></li>
                        <li><span>Таблица попыток входа</span> <?php echo $db_mgr->table_exists($db_mgr->get_attempts_table()) ? '<span class="asb-badge asb-badge-success">Создана</span>' : '<span class="asb-badge asb-badge-danger">Отсутствует</span>'; ?></li>
                        <li><span>Таблица разблокировок</span> <?php echo $db_mgr->table_exists($db_mgr->get_unblock_table()) ? '<span class="asb-badge asb-badge-success">Создана</span>' : '<span class="asb-badge asb-badge-danger">Отсутствует</span>'; ?></li>
                        <li><span>Версия PHP</span> <span class="asb-badge asb-badge-info"><?php echo esc_html(PHP_VERSION); ?></span></li>
                        <li><span>Последний бекап .htaccess</span> <span><?php echo esc_html($htaccess_mgr->get_last_backup_label()); ?></span></li>
                    </ul>
                </div>

                <div class="asb-card">
                    <h3>Активные модули защиты</h3>
                    <ul class="asb-status-list">
                        <li><span>IP-блокировка (.htaccess)</span> <?php echo !empty($current_ips) ? '<span class="asb-badge asb-badge-success">' . count(ASB_IP_Helper::parse_lines($current_ips)) . ' записей</span>' : '<span class="asb-badge asb-badge-muted">Выкл</span>'; ?></li>
                        <li><span>Защита wp-login.php</span> <?php echo $current_prot['wp_login'] ? '<span class="asb-badge asb-badge-success">Активна</span>' : '<span class="asb-badge asb-badge-muted">Выкл</span>'; ?></li>
                        <li><span>Защита xmlrpc.php</span> <?php echo $current_prot['xmlrpc'] ? '<span class="asb-badge asb-badge-success">Активна</span>' : '<span class="asb-badge asb-badge-muted">Выкл</span>'; ?></li>
                        <li><span>Брутфорс-защита</span> <?php echo get_option('asb_brute_force_enabled') ? '<span class="asb-badge asb-badge-success">Активна</span>' : '<span class="asb-badge asb-badge-muted">Выкл</span>'; ?></li>
                        <li><span>Внешние чёрные списки</span> <?php echo get_option('asb_myipms_enabled') === '1' ? '<span class="asb-badge asb-badge-success">' . count($enabled_sources) . ' ист.</span>' : '<span class="asb-badge asb-badge-muted">Выкл</span>'; ?></li>
                        <li><span>Ежедневный отчёт Telegram</span> <?php echo get_option('asb_telegram_daily_report') === '1' ? '<span class="asb-badge asb-badge-success">' . esc_html(get_option('asb_telegram_report_time', '09:00')) . '</span>' : '<span class="asb-badge asb-badge-muted">Выкл</span>'; ?></li>
                        <?php do_action('asb_render_status_items'); ?>
                        <li><span>REST API (/wp-json/asb/v1/)</span> <span class="asb-badge asb-badge-success">Доступен</span></li>
                    </ul>
                </div>
            </div>
        </div>
    </div>

    <!-- Модальное окно истории блокировок -->
    <div id="history-modal" class="asb-modal">
        <div class="asb-modal-content">
            <button type="button" class="asb-modal-close" aria-label="Закрыть">&times;</button>
            <h2 style="margin-top:0;">История попыток входа: <span id="modal-ip" class="asb-ip-code"></span></h2>
            <div id="modal-history-content"><p>Загрузка...</p></div>
        </div>
    </div>
</div>
