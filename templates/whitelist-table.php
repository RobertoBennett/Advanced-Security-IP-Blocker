<?php
/**
 * Template: Whitelist Table + Bulk Actions + Pagination.
 *
 * @var string[] $paged_data
 * @var int      $total
 * @var int      $page
 * @var int      $pages
 */

defined('ABSPATH') || exit;
?>
<div class="asb-toolbar">
    <div class="asb-toolbar-group">
        <select id="whitelist-bulk-action" class="asb-select">
            <option value="-1">Массовые действия</option>
            <option value="delete">Удалить выбранные</option>
        </select>
        <button type="button" class="asb-btn asb-btn-sm" id="do-whitelist-bulk">Применить</button>
    </div>
    <span class="asb-badge asb-badge-success">В белом списке: <?php echo (int) $total; ?></span>
</div>

<div class="asb-table-responsive">
    <table class="asb-table">
        <thead>
            <tr>
                <th class="check-col"><input type="checkbox" id="cb-select-all-whitelist"></th>
                <th>IP / CIDR / ASN</th>
                <th>Формат</th>
                <th>Действия</th>
            </tr>
        </thead>
        <tbody>
            <?php if (empty($paged_data)) : ?>
                <tr><td colspan="4" style="text-align:center;">Белый список пуст или ничего не найдено.</td></tr>
            <?php else : ?>
                <?php foreach ($paged_data as $ip) : ?>
                    <tr>
                        <td class="check-col"><input type="checkbox" name="whitelist_check[]" value="<?php echo esc_attr($ip); ?>"></td>
                        <td><span class="asb-ip-code"><?php echo esc_html($ip); ?></span></td>
                        <td><span class="asb-badge asb-badge-muted"><?php echo esc_html(ASB_IP_Helper::get_entry_type($ip)); ?></span></td>
                        <td>
                            <button type="button" class="asb-btn asb-btn-sm asb-btn-danger whitelist-delete-single" data-ip="<?php echo esc_attr($ip); ?>">Удалить</button>
                        </td>
                    </tr>
                <?php endforeach; ?>
            <?php endif; ?>
        </tbody>
    </table>
</div>

<?php if ($pages > 1) : ?>
    <div class="asb-pagination">
        <span>Страница <strong class="current-page"><?php echo (int) $page; ?></strong> из <strong><?php echo (int) $pages; ?></strong></span>
        <div class="asb-pagination-links">
            <?php if ($page > 1) : ?>
                <a class="asb-page-btn whitelist-nav" href="#" data-page="1">«</a>
                <a class="asb-page-btn whitelist-nav" href="#" data-page="<?php echo (int) ($page - 1); ?>">‹</a>
            <?php endif; ?>
            <?php if ($page < $pages) : ?>
                <a class="asb-page-btn whitelist-nav" href="#" data-page="<?php echo (int) ($page + 1); ?>">›</a>
                <a class="asb-page-btn whitelist-nav" href="#" data-page="<?php echo (int) $pages; ?>">»</a>
            <?php endif; ?>
        </div>
    </div>
<?php endif; ?>
