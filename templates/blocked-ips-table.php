<?php
/**
 * Template: Blocked IPs Table + Bulk Actions + Pagination.
 *
 * @var array $data
 * @var int   $page
 * @var int   $pages
 * @var int   $per_page
 * @var int[] $allowed_limits
 */

defined('ABSPATH') || exit;

$type_badges = [
    'temporary' => '<span class="asb-badge asb-badge-warning">Временная</span>',
    'permanent' => '<span class="asb-badge asb-badge-danger">Постоянная (WP)</span>',
    'htaccess'  => '<span class="asb-badge asb-badge-purple">.htaccess</span>',
];
?>
<div class="asb-toolbar">
    <div class="asb-toolbar-group">
        <select id="blocked-bulk-action" class="asb-select">
            <option value="-1">Массовые действия</option>
            <option value="unblock">Разблокировать выбранные</option>
            <option value="whitelist">В белый список (и разблокировать)</option>
        </select>
        <button type="button" class="asb-btn asb-btn-sm" id="do-blocked-bulk">Применить</button>
    </div>
    <div class="asb-toolbar-group">
        <label for="asb-blocked-per-page" style="font-size:13px;font-weight:600;">Выводить по:</label>
        <select id="asb-blocked-per-page" class="asb-select">
            <?php foreach ($allowed_limits as $lim) : ?>
                <option value="<?php echo (int) $lim; ?>" <?php selected($per_page, $lim); ?>><?php echo (int) $lim; ?></option>
            <?php endforeach; ?>
        </select>
        <span class="asb-badge asb-badge-info">Всего: <?php echo (int) $data['total']; ?></span>
    </div>
</div>

<?php if (empty($data['blocks'])) : ?>
    <div class="asb-alert asb-alert-info" style="margin-bottom:0;">Заблокированные IP не найдены.</div>
<?php else : ?>
    <div class="asb-table-responsive">
        <table class="asb-table">
            <thead>
                <tr>
                    <th class="check-col"><input type="checkbox" id="cb-select-all-blocked"></th>
                    <th>IP / CIDR / ASN</th>
                    <th>Тип блокировки</th>
                    <th>Тип атаки</th>
                    <th>Местоположение</th>
                    <th>User-Agent</th>
                    <th>Последняя активность</th>
                    <th>Действия</th>
                </tr>
            </thead>
            <tbody>
            <?php foreach ($data['blocks'] as $b) :
                $entry_type   = ASB_IP_Helper::get_entry_type($b['ip']);
                $ip_attr      = esc_attr($b['ip']);
                $attack_label = (string) ($b['attack_label'] ?? 'Блокировка IP');
                $attack_tag   = (string) ($b['attack_tag'] ?? '');
                $attack_badge = (string) ($b['attack_badge'] ?? 'asb-badge-muted');
                $detail_str   = (string) ($b['detail'] ?? '');
                $loc_str      = trim((string) ($b['location'] ?? ''));
                $ua_full      = (string) ($b['user_agent'] ?? '');
                $ua_short     = strlen($ua_full) > 46 ? (substr($ua_full, 0, 46) . '...') : $ua_full;
            ?>
                <tr>
                    <td class="check-col">
                        <input type="checkbox" name="blocked_check[]" value="<?php echo $ip_attr; ?>">
                    </td>
                    <td>
                        <span class="asb-ip-code"><?php echo esc_html($b['ip']); ?></span>
                        <div class="asb-attack-sub"><span class="asb-badge asb-badge-muted"><?php echo esc_html($entry_type); ?></span></div>
                    </td>
                    <td><?php echo $type_badges[$b['type']] ?? esc_html($b['type']); ?></td>
                    <td>
                        <span class="asb-badge <?php echo esc_attr($attack_badge); ?>"><?php echo esc_html($attack_label); ?></span>
                        <?php if ($attack_tag !== '' || $detail_str !== '') : ?>
                            <div class="asb-attack-sub" title="<?php echo esc_attr($detail_str); ?>">
                                <?php if ($attack_tag !== '') : ?>
                                    <code><?php echo esc_html($attack_tag); ?></code>
                                <?php endif; ?>
                                <?php if ($detail_str !== '') : ?>
                                    <span><?php echo esc_html(strlen($detail_str) > 38 ? (substr($detail_str, 0, 38) . '...') : $detail_str); ?></span>
                                <?php endif; ?>
                            </div>
                        <?php endif; ?>
                    </td>
                    <td class="asb-loc-cell">
                        <?php echo $loc_str !== '' ? esc_html($loc_str) : '<span class="asb-muted">—</span>'; ?>
                    </td>
                    <td class="asb-ua-cell" title="<?php echo esc_attr($ua_full); ?>">
                        <?php echo $ua_short !== '' ? esc_html($ua_short) : '<span class="asb-muted">—</span>'; ?>
                    </td>
                    <td><?php echo esc_html($b['last_attempt']); ?></td>
                    <td>
                        <div class="asb-btn-group">
                            <button type="button" class="asb-btn asb-btn-sm asb-btn-danger asb-unblock-single" data-ip="<?php echo $ip_attr; ?>">Разблокировать</button>
                            <button type="button" class="asb-btn asb-btn-sm asb-btn-whitelist asb-quick-whitelist" data-ip="<?php echo $ip_attr; ?>">+ В белый список</button>
                            <button type="button" class="asb-btn asb-btn-sm view-history-btn" data-ip="<?php echo $ip_attr; ?>">История</button>
                        </div>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>

    <?php if ($pages > 1) : ?>
        <div class="asb-pagination">
            <span>Страница <strong class="current-page"><?php echo (int) $page; ?></strong> из <strong><?php echo (int) $pages; ?></strong> (показано <?php echo count($data['blocks']); ?> из <?php echo (int) $data['total']; ?>)</span>
            <div class="asb-pagination-links">
                <?php if ($page > 1) : ?>
                    <a class="asb-page-btn" href="#" data-page="1">«</a>
                    <a class="asb-page-btn" href="#" data-page="<?php echo (int) ($page - 1); ?>">‹</a>
                <?php endif; ?>
                <?php if ($page < $pages) : ?>
                    <a class="asb-page-btn" href="#" data-page="<?php echo (int) ($page + 1); ?>">›</a>
                    <a class="asb-page-btn" href="#" data-page="<?php echo (int) $pages; ?>">»</a>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>
<?php endif; ?>
