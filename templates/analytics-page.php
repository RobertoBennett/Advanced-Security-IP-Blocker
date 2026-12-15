<?php
/**
 * Template: Standalone Analytics Submenu Page.
 *
 * @var array    $data
 * @var string[] $day_labels
 * @var int[]    $day_values
 * @var string[] $type_labels
 * @var int[]    $type_values
 */

defined('ABSPATH') || exit;
?>
<div class="wrap asb-wrap">
    <div class="asb-tab-header">
        <h2>Аналитика атак (30 дней)</h2>
        <a class="asb-btn asb-btn-primary" href="<?php echo esc_url(admin_url('options-general.php?page=advanced-security-blocker#tab-analytics')); ?>">Открыть в главной панели</a>
    </div>
    <div class="asb-stats-grid">
        <div class="asb-stat-card"><div class="asb-stat-number"><?php echo number_format((int) $data['total_attacks']); ?></div><div class="asb-stat-label">Всего атак в журнале</div></div>
        <div class="asb-stat-card"><div class="asb-stat-number danger"><?php echo number_format((int) $data['blocked_ips_count']); ?></div><div class="asb-stat-label">Активных блокировок IP</div></div>
        <div class="asb-stat-card"><div class="asb-stat-number success"><?php echo number_format((int) $data['unique_attackers_count']); ?></div><div class="asb-stat-label">Уникальных атакующих</div></div>
    </div>
    <div class="asb-charts-grid">
        <div class="asb-card"><h3>Атаки за последние 30 дней</h3><div class="asb-chart-wrapper"><canvas id="asb-standalone-time"></canvas></div></div>
        <div class="asb-card"><h3>Распределение по типам</h3><div class="asb-chart-wrapper"><canvas id="asb-standalone-type"></canvas></div></div>
    </div>
</div>
<script>
document.addEventListener('DOMContentLoaded', function() {
    if (typeof Chart === 'undefined') return;
    var tCtx = document.getElementById('asb-standalone-time');
    if (tCtx) {
        new Chart(tCtx, {
            type: 'line',
            data: {
                labels: <?php echo wp_json_encode($day_labels); ?>,
                datasets: [{
                    label: 'Атаки',
                    data: <?php echo wp_json_encode($day_values); ?>,
                    borderColor: '#2563eb',
                    backgroundColor: 'rgba(37,99,235,0.15)',
                    fill: true,
                    tension: 0.3
                }]
            },
            options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
        });
    }
    var pCtx = document.getElementById('asb-standalone-type');
    if (pCtx && <?php echo count($type_labels); ?> > 0) {
        new Chart(pCtx, {
            type: 'doughnut',
            data: {
                labels: <?php echo wp_json_encode($type_labels); ?>,
                datasets: [{
                    data: <?php echo wp_json_encode($type_values); ?>,
                    backgroundColor: ['#dc2626', '#2563eb', '#16a34a', '#d97706', '#7c3aed', '#0891b2']
                }]
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right' } } }
        });
    }
});
</script>
