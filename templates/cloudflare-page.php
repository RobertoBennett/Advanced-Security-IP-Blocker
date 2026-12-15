<?php
/**
 * Template: Standalone Cloudflare Settings Page (backward-compatible submenu).
 */

defined('ABSPATH') || exit;
?>
<div class="wrap">
    <h1>Cloudflare Integration</h1>
    <p>Вы также можете управлять настройками Cloudflare без перезагрузки прямо на вкладке <a href="<?php echo esc_url(admin_url('options-general.php?page=advanced-security-blocker#tab-cloudflare')); ?>">Безопасность → Cloudflare</a>.</p>
    <form method="post" action="options.php">
        <?php
        settings_fields('asb_cloudflare_settings');
        do_settings_sections('asb_cloudflare');
        submit_button();
        ?>
    </form>
</div>
