/**
 * Advanced Security IP Blocker v2.4.1 — Admin Controller.
 *
 * Рефакторинг:
 * - Единый хелпер AJAX-запросов ASBAdmin.post() с авто-подстановкой nonce и обработкой ошибок;
 * - Мемоизация счётчика строк в textarea (не перестраивает DOM, если число строк не изменилось);
 * - Полная обратная совместимость глобальных функций (asbShowToast, asbEscapeHtml, asbRenderLogBox, asbUpdateKpis, addCurrentIP).
 */
jQuery(document).ready(function($) {
    'use strict';

    if (typeof asb_ajax === 'undefined') {
        return;
    }

    /* ============================================================
       Core Shared Utilities (ASBAdmin)
    ============================================================ */
    var $toastContainer = $('#asb-toast-container');
    if (!$toastContainer.length) {
        $toastContainer = $('<div id="asb-toast-container" class="asb-toast-container" aria-live="polite"></div>').appendTo('body');
    }

    function showToast(message, type) {
        type = type || 'success';
        var icon = type === 'error' ? 'dashicons-warning' : (type === 'info' ? 'dashicons-info' : 'dashicons-yes-alt');
        var $toast = $('<div class="asb-toast asb-toast-' + type + '"><span class="dashicons ' + icon + '"></span><span></span></div>');
        $toast.find('span').last().text(message);
        $toastContainer.append($toast);
        setTimeout(function() {
            $toast.fadeOut(260, function() { $(this).remove(); });
        }, 4200);
    }

    function escapeHtml(str) {
        if (str === null || str === undefined) {
            return '';
        }
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
    }

    function renderLogBox($target, logItems) {
        if (!$target.length) {
            return;
        }
        if (!logItems || !logItems.length) {
            $target.hide().empty();
            return;
        }
        var itemsHtml = logItems.map(function(line) {
            return '<li>' + escapeHtml(line) + '</li>';
        }).join('');
        $target.html('<strong>Журнал операций:</strong><ul>' + itemsHtml + '</ul>').slideDown(150);
    }

    function updateHeaderKpis(kpis) {
        if (!kpis) {
            return;
        }
        if (typeof kpis.total_blocked !== 'undefined') $('#asb-kpi-blocked').text(kpis.total_blocked);
        if (typeof kpis.attacks_24h !== 'undefined')   $('#asb-kpi-attacks').text(kpis.attacks_24h);
        if (typeof kpis.external_count !== 'undefined') $('#asb-kpi-external').text(kpis.external_count);
        if (typeof kpis.whitelist_count !== 'undefined') $('#asb-kpi-whitelist').text(kpis.whitelist_count);
    }

    function postAction(action, data, options) {
        var payload = $.extend({ action: action, nonce: asb_ajax.nonce }, data || {});
        return $.ajax($.extend({
            url: asb_ajax.ajax_url,
            type: 'POST',
            data: payload
        }, options || {}));
    }

    function withButtonLoading($btn, loadingText, jqXHR) {
        var origHtml = $btn.html();
        $btn.prop('disabled', true).html('<span class="asb-spinner"></span> ' + loadingText);
        return jqXHR.always(function() {
            $btn.prop('disabled', false).html(origHtml);
        });
    }

    window.ASBAdmin = {
        post: postAction,
        toast: showToast,
        escapeHtml: escapeHtml,
        renderLogBox: renderLogBox,
        updateKpis: updateHeaderKpis,
        withButtonLoading: withButtonLoading
    };

    // Обратная совместимость с модулями
    window.asbShowToast    = showToast;
    window.asbEscapeHtml   = escapeHtml;
    window.asbRenderLogBox = renderLogBox;
    window.asbUpdateKpis   = updateHeaderKpis;

    /* ============================================================
       Optimized Line Numbers in Textareas (Memoized Line Count)
    ============================================================ */
    function updateLineNumbers(txt, ln) {
        var count = (txt.value.match(/\n/g) || []).length + 1;
        if (ln.dataset.lineCount !== String(count)) {
            var arr = new Array(count);
            for (var i = 0; i < count; i++) {
                arr[i] = i + 1;
            }
            ln.textContent = arr.join('\n') + '\n';
            ln.dataset.lineCount = String(count);
        }
        ln.scrollTop = txt.scrollTop;
    }

    function initLineNumbers() {
        $('.ip-blocker-textarea-wrapper').each(function() {
            var $wrap = $(this);
            var ta = $wrap.find('textarea')[0];
            var ln = $wrap.find('.ip-blocker-line-numbers')[0];
            if (ta && ln && !ta.dataset.asbLineInit) {
                ta.dataset.asbLineInit = '1';
                updateLineNumbers(ta, ln);
                ta.addEventListener('input', function() { updateLineNumbers(ta, ln); });
                ta.addEventListener('scroll', function() { ln.scrollTop = ta.scrollTop; });
            }
        });
    }
    initLineNumbers();

    /* ============================================================
       Tab Switching Without Page Reload
    ============================================================ */
    var statsTimer      = null;
    var analyticsLoaded = false;
    var analyticsCharts = { time: null, type: null };
    var blockedState    = {
        page: 1,
        search: '',
        per_page: parseInt(asb_ajax.blocked_per_page, 10) || 20
    };
    var whitelistState = {
        page: 1,
        search: ''
    };

    function resolveInitialTab() {
        var hash = window.location.hash ? window.location.hash.replace('#', '') : '';
        if (hash && $('#' + hash + '.asb-tab-content').length) {
            return hash;
        }
        var tabParam = new URLSearchParams(window.location.search).get('tab');
        if (tabParam) {
            var mapped = tabParam.indexOf('tab-') === 0 ? tabParam : 'tab-' + tabParam;
            if ($('#' + mapped + '.asb-tab-content').length) {
                return mapped;
            }
        }
        try {
            var saved = localStorage.getItem('asb_active_tab');
            if (saved && $('#' + saved + '.asb-tab-content').length) {
                return saved;
            }
        } catch (e) {}
        return 'tab-ip-blocking';
    }

    function showTab(id, pushHistory) {
        var $target = $('#' + id);
        if (!$target.length) {
            return;
        }

        $('.asb-tab-content').removeClass('active').hide();
        $('.asb-tab-btn').removeClass('active');

        $target.addClass('active').show();
        $('.asb-tab-btn[data-tab="' + id + '"]').addClass('active');

        try {
            localStorage.setItem('asb_active_tab', id);
        } catch (e) {}

        if (pushHistory !== false && window.history && window.history.replaceState) {
            window.history.replaceState(null, '', '#' + id);
        }

        initLineNumbers();
        $target.find('.ip-blocker-textarea-wrapper').each(function() {
            var ta = $(this).find('textarea')[0];
            var ln = $(this).find('.ip-blocker-line-numbers')[0];
            if (ta && ln) {
                updateLineNumbers(ta, ln);
            }
        });

        if (id === 'tab-brute-force') {
            initAutoRefresh();
        } else {
            clearInterval(statsTimer);
        }

        if (id === 'tab-whitelist') {
            fetchWhitelist(whitelistState.page, whitelistState.search);
        } else if (id === 'tab-manage-blocks') {
            fetchBlockedIps(blockedState.page, blockedState.search, blockedState.per_page);
        } else if (id === 'tab-analytics') {
            loadAnalyticsTab(!analyticsLoaded);
        }

        $(document).trigger('asb:tab-shown', [id]);
    }

    $('.asb-tab-btn').on('click', function(e) {
        e.preventDefault();
        showTab($(this).data('tab'), true);
    });

    if ($('.asb-tab-btn').length) {
        showTab(resolveInitialTab(), false);
    }

    /* ============================================================
       Unified AJAX Form Saving
    ============================================================ */
    $(document).on('submit', '.asb-ajax-form', function(e) {
        e.preventDefault();
        var $form      = $(this);
        var section    = $form.data('section');
        var $submitBtn = $form.find('button[type="submit"]').first();
        var $logBox    = $form.closest('.asb-tab-content').find('.asb-tab-log').first();

        var payload = $form.serializeArray();
        payload.push({ name: 'action', value: 'asb_save_settings' });
        payload.push({ name: 'nonce', value: asb_ajax.nonce });
        payload.push({ name: 'section', value: section });

        var req = $.ajax({
            url: asb_ajax.ajax_url,
            type: 'POST',
            data: payload,
            success: function(res) {
                if (res && res.success) {
                    showToast(res.data.message || 'Настройки сохранены', 'success');
                    if (res.data.log && res.data.log.length) renderLogBox($logBox, res.data.log);
                    if (res.data.kpis) updateHeaderKpis(res.data.kpis);
                    if (res.data.extra) {
                        var ex = res.data.extra;
                        if (typeof ex.last_update !== 'undefined')    $('#asb-ext-last-update').text(ex.last_update);
                        if (typeof ex.next_cron !== 'undefined')      $('#asb-ext-next-cron').text(ex.next_cron);
                        if (typeof ex.tg_next_report !== 'undefined') $('#asb-tg-next-report').text(ex.tg_next_report);
                        if (typeof ex.cf_status_html !== 'undefined') $('#asb-cf-status-badge').html(ex.cf_status_html);
                        if (typeof ex.source_stats !== 'undefined')   updateSourceCardsStats(ex.source_stats);
                    }
                } else {
                    showToast((res && res.data && res.data.message) ? res.data.message : 'Ошибка сохранения настроек', 'error');
                    if (res && res.data && res.data.log && res.data.log.length) renderLogBox($logBox, res.data.log);
                }
            },
            error: function() {
                showToast('Ошибка соединения с сервером', 'error');
            }
        });

        withButtonLoading($submitBtn, 'Сохранение...', req);
    });

    /* ============================================================
       Add Current IP Helper
    ============================================================ */
    window.addCurrentIP = function(targetId) {
        var textarea = document.getElementById(targetId || 'login_whitelist_ips');
        var ip       = asb_ajax.current_user_ip;
        if (!textarea || !ip) {
            return;
        }

        var currentVal = textarea.value.trim();
        var lines      = currentVal ? currentVal.split('\n').map(function(s) { return s.trim(); }) : [];
        if (lines.indexOf(ip) === -1) {
            textarea.value = currentVal + (currentVal ? '\n' : '') + ip;
            textarea.dispatchEvent(new Event('input'));
            showToast('IP ' + ip + ' добавлен в поле', 'success');
        } else {
            showToast('IP ' + ip + ' уже есть в поле', 'info');
        }
    };

    $('#asb-whitelist-fill-my-ip').on('click', function() {
        window.addCurrentIP('whitelist_ip');
    });

    /* ============================================================
       Brute-Force Stats Auto-Refresh
    ============================================================ */
    function updateStats() {
        $('#manual-refresh-stats').prop('disabled', true);
        $('#last-updated').html('<span class="asb-spinner"></span> Обновление...');

        postAction('asb_get_login_stats').done(function(r) {
            if (!r || !r.success) {
                $('#last-updated').text('Ошибка обновления');
                return;
            }
            $('#stat-total-attempts').text(r.data.total_attempts);
            $('#stat-blocked-ips').text(r.data.blocked_ips);
            $('#asb-kpi-attacks').text(r.data.total_attempts);

            var topHtml = (r.data.top_ips || []).map(function(item) {
                var isBlocked   = parseInt(item.is_blocked, 10) === 1;
                var statusBadge = isBlocked
                    ? '<span class="asb-badge asb-badge-danger">Заблокирован</span>'
                    : '<span class="asb-badge asb-badge-success">Активен</span>';
                var ipEsc       = escapeHtml(item.ip_address);
                var locHtml     = item.location ? escapeHtml(item.location) : '<span class="asb-muted">—</span>';
                var atkLabel    = item.attack_label || (isBlocked ? 'Брутфорс входа' : 'Неудачный вход');
                var atkBadge    = item.attack_badge || (isBlocked ? 'asb-badge-danger' : 'asb-badge-warning');
                return '<tr>' +
                    '<td><span class="asb-ip-code">' + ipEsc + '</span></td>' +
                    '<td class="asb-loc-cell">' + locHtml + '</td>' +
                    '<td><span class="asb-badge ' + escapeHtml(atkBadge) + '">' + escapeHtml(atkLabel) + '</span></td>' +
                    '<td><strong>' + escapeHtml(item.attempts) + '</strong></td>' +
                    '<td>' + statusBadge + '</td>' +
                    '<td><div class="asb-btn-group">' +
                        '<button type="button" class="asb-btn asb-btn-sm asb-btn-whitelist asb-quick-whitelist" data-ip="' + ipEsc + '">+ В белый список</button>' +
                        (isBlocked ? '' : '<button type="button" class="asb-btn asb-btn-sm asb-btn-danger asb-quick-block" data-ip="' + ipEsc + '">Заблокировать</button>') +
                    '</div></td>' +
                '</tr>';
            }).join('');
            $('#top-ips-body').html(topHtml || '<tr><td colspan="6">Нет данных за последние 24 часа</td></tr>');

            var recentHtml = (r.data.recent_attempts || []).map(function(a) {
                var uaFull   = a.user_agent || '';
                var uaShort  = uaFull.length > 50 ? uaFull.substring(0, 50) + '...' : uaFull;
                var ipEsc    = escapeHtml(a.ip_address);
                var locHtml  = a.location ? escapeHtml(a.location) : '<span class="asb-muted">—</span>';
                var isBlk    = parseInt(a.blocked, 10) === 1;
                var atkLabel = a.attack_label || (isBlk ? 'Брутфорс входа' : 'Неудачный вход');
                var atkBadge = a.attack_badge || (isBlk ? 'asb-badge-danger' : 'asb-badge-warning');
                var badge    = isBlk
                    ? '<span class="asb-badge asb-badge-danger">Заблокирован</span>'
                    : '<span class="asb-badge asb-badge-warning">Неудачный вход</span>';
                return '<tr>' +
                    '<td>' + escapeHtml(a.attempt_time_fmt || a.attempt_time) + '</td>' +
                    '<td><span class="asb-ip-code">' + ipEsc + '</span></td>' +
                    '<td class="asb-loc-cell">' + locHtml + '</td>' +
                    '<td>' + escapeHtml(a.username) + '</td>' +
                    '<td><span class="asb-badge ' + escapeHtml(atkBadge) + '">' + escapeHtml(atkLabel) + '</span></td>' +
                    '<td>' + badge + '</td>' +
                    '<td class="asb-ua-cell" title="' + escapeHtml(uaFull) + '">' + escapeHtml(uaShort) + '</td>' +
                    '<td><button type="button" class="asb-btn asb-btn-sm asb-btn-whitelist asb-quick-whitelist" data-ip="' + ipEsc + '">+ В белый список</button></td>' +
                '</tr>';
            }).join('');
            $('#recent-attempts-body').html(recentHtml || '<tr><td colspan="8">Нет записей</td></tr>');
            $('#last-updated').text('Обновлено: ' + new Date().toLocaleTimeString());
        }).fail(function() {
            $('#last-updated').text('Ошибка обновления');
        }).always(function() {
            $('#manual-refresh-stats').prop('disabled', false);
        });
    }

    function initAutoRefresh() {
        clearInterval(statsTimer);
        if ($('#auto-refresh-stats').is(':checked')) {
            statsTimer = setInterval(updateStats, 30000);
        }
    }

    $('#manual-refresh-stats').on('click', function(e) {
        e.preventDefault();
        updateStats();
    });

    $('#auto-refresh-stats').on('change', function() {
        initAutoRefresh();
        if ($(this).is(':checked')) {
            updateStats();
        }
    });

    $('#asb-cleanup-attempts-btn').on('click', function() {
        if (!confirm('Очистить записи попыток входа старше 30 дней?')) return;
        var $btn = $(this).prop('disabled', true);
        postAction('asb_cleanup_old_attempts').done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Старые записи удалены', 'success');
                updateStats();
            } else {
                showToast('Ошибка очистки записей', 'error');
            }
        }).always(function() { $btn.prop('disabled', false); });
    });

    /* ============================================================
       External Blacklist Sources
    ============================================================ */
    function updateSourceCardsStats(stats) {
        if (!stats) return;
        Object.keys(stats).forEach(function(key) {
            var info  = stats[key];
            var $card = $('.asb-source-card[data-source="' + key + '"]');
            if ($card.length && info) {
                $card.find('.asb-source-count').text((info.count || 0) + ' IP');
                $card.find('.asb-source-updated').text(info.updated || 'Никогда');
            }
        });
    }

    $(document).on('change', '.asb-source-checkbox', function() {
        $(this).closest('.asb-source-card').toggleClass('selected', $(this).is(':checked'));
    });

    $('#asb-sources-select-all').on('click', function() {
        $('.asb-source-checkbox').prop('checked', true).trigger('change');
        showToast('Выбраны все источники', 'info');
    });

    $('#asb-sources-select-rec').on('click', function() {
        $('.asb-source-checkbox').each(function() {
            var isRec = String($(this).data('recommended')) === '1';
            $(this).prop('checked', isRec).trigger('change');
        });
        showToast('Выбраны рекомендуемые источники (без Tor)', 'info');
    });

    $('#asb-sources-deselect-all').on('click', function() {
        $('.asb-source-checkbox').prop('checked', false).trigger('change');
        showToast('Выбор снят со всех источников', 'info');
    });

    function runExternalUpdate(singleSource, $triggerBtn) {
        var selectedSources = $('.asb-source-checkbox:checked').map(function() {
            return $(this).val();
        }).get();

        if (!singleSource && !selectedSources.length) {
            showToast('Выберите хотя бы один источник IP', 'info');
            return;
        }

        var $logBox = $('#tab-myipms .asb-tab-log');
        var req = postAction('asb_run_myipms_update', {
            single_source: singleSource || '',
            sources: selectedSources,
            mode: $('input[name="myipms_mode"]:checked').val() || 'htaccess'
        }, { timeout: 120000 }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Списки обновлены', 'success');
                if (res.data.log_lines) renderLogBox($logBox, res.data.log_lines);
                if (res.data.last_update) $('#asb-ext-last-update').text(res.data.last_update);
                if (typeof res.data.total_count !== 'undefined') $('#asb-ext-total-count').text(res.data.total_count);
                if (res.data.source_stats) updateSourceCardsStats(res.data.source_stats);
                if (res.data.kpis) updateHeaderKpis(res.data.kpis);
            } else {
                showToast((res && res.data && res.data.message) ? res.data.message : 'Ошибка обновления списков', 'error');
                if (res && res.data && res.data.log_lines) renderLogBox($logBox, res.data.log_lines);
            }
        }).fail(function() {
            showToast('Превышено время ожидания или ошибка сети', 'error');
        });

        withButtonLoading($triggerBtn, 'Загрузка...', req);
    }

    $('#force_update_myipms').on('click', function(e) {
        e.preventDefault();
        runExternalUpdate('', $(this));
    });

    $(document).on('click', '.asb-update-single-source', function(e) {
        e.preventDefault();
        var key = $(this).data('source');
        var $cb = $('.asb-source-checkbox[value="' + key + '"]');
        if ($cb.length && !$cb.is(':checked')) {
            $cb.prop('checked', true).trigger('change');
        }
        runExternalUpdate(key, $(this));
    });

    $('#asb-clear-external-btn').on('click', function() {
        if (!confirm('Удалить все правила внешних чёрных списков из .htaccess и кеша?')) return;
        var $btn = $(this).prop('disabled', true);
        postAction('asb_clear_external_lists').done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Внешние правила очищены', 'success');
                $('#asb-ext-total-count').text('0');
                if (res.data.kpis) updateHeaderKpis(res.data.kpis);
            } else {
                showToast('Ошибка очистки', 'error');
            }
        }).always(function() { $btn.prop('disabled', false); });
    });

    /* ============================================================
       Blocked IPs Management & Export
    ============================================================ */
    function fetchBlockedIps(page, search, perPage) {
        var $container = $('#blocked-ips-table-container');
        if (!$container.length) return;

        blockedState.page   = page || 1;
        blockedState.search = typeof search !== 'undefined' ? search : blockedState.search;
        if (perPage) blockedState.per_page = parseInt(perPage, 10);

        $container.css('opacity', '0.5');

        postAction('asb_get_blocked_ips_table', {
            page: blockedState.page,
            search: blockedState.search,
            per_page: blockedState.per_page
        }).done(function(response) {
            if (response && response.success) {
                $container.html(response.data.table_html);
                if (response.data.kpis) updateHeaderKpis(response.data.kpis);
            } else {
                showToast('Ошибка загрузки списка заблокированных IP', 'error');
            }
        }).fail(function() {
            showToast('Ошибка соединения с сервером', 'error');
        }).always(function() {
            $container.css('opacity', '1');
        });
    }

    $(document).on('change', '#asb-blocked-per-page', function() {
        var per = parseInt($(this).val(), 10) || 20;
        fetchBlockedIps(1, blockedState.search, per);
        showToast('Отображается по ' + per + ' записей', 'info');
    });

    $(document).on('click', '#blocked-ips-table-container .asb-page-btn', function(e) {
        e.preventDefault();
        var page = parseInt($(this).data('page'), 10);
        if (page) fetchBlockedIps(page, blockedState.search, blockedState.per_page);
    });

    $('#ip-search-form').on('submit', function(e) {
        e.preventDefault();
        fetchBlockedIps(1, $('#ip-search').val(), blockedState.per_page);
    });

    $('#asb-ip-search-reset').on('click', function() {
        $('#ip-search').val('');
        fetchBlockedIps(1, '', blockedState.per_page);
    });

    $(document).on('change', '#cb-select-all-blocked', function() {
        $('input[name="blocked_check[]"]').prop('checked', $(this).is(':checked'));
    });

    $(document).on('click', '.asb-unblock-single', function(e) {
        e.preventDefault();
        var ip = $(this).data('ip');
        if (!confirm('Разблокировать ' + ip + '?')) return;
        var $btn = $(this).prop('disabled', true);

        postAction('asb_batch_unblock_ip', { ips: [ip] }).done(function(res) {
            if (res && res.success) {
                showToast('Разблокировано: ' + ip, 'success');
                fetchBlockedIps(blockedState.page, blockedState.search, blockedState.per_page);
            } else {
                showToast((res && res.data) ? res.data : 'Ошибка разблокировки', 'error');
                $btn.prop('disabled', false);
            }
        }).fail(function() {
            showToast('Ошибка соединения', 'error');
            $btn.prop('disabled', false);
        });
    });

    $(document).on('click', '.asb-quick-whitelist', function(e) {
        e.preventDefault();
        var ip = $(this).data('ip');
        if (!ip || !confirm('Добавить ' + ip + ' в белый список (и разблокировать, если заблокирован)?')) return;

        var $btn = $(this).prop('disabled', true);
        postAction('asb_quick_add_whitelist', { ips: [ip] }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || ('Добавлено в белый список: ' + ip), 'success');
                if (res.data.kpis) updateHeaderKpis(res.data.kpis);
                if ($('#tab-manage-blocks').is(':visible')) fetchBlockedIps(blockedState.page, blockedState.search, blockedState.per_page);
                if ($('#tab-brute-force').is(':visible')) updateStats();
            } else {
                showToast((res && res.data && res.data.message) ? res.data.message : 'Ошибка добавления в белый список', 'error');
            }
        }).fail(function() {
            showToast('Ошибка соединения с сервером', 'error');
        }).always(function() { $btn.prop('disabled', false); });
    });

    $(document).on('click', '.asb-quick-block', function(e) {
        e.preventDefault();
        var ip = $(this).data('ip');
        if (!ip || !confirm('Заблокировать ' + ip + '?')) return;
        var $btn   = $(this).prop('disabled', true);
        var reason = $(this).data('reason') || 'Быстрая блокировка из панели';

        postAction('asb_batch_block_ip', { ip: ip, reason: reason }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || ('Заблокирован: ' + ip), 'success');
                if (res.data && res.data.kpis) updateHeaderKpis(res.data.kpis);
                if ($('#tab-brute-force').is(':visible')) updateStats();
            } else {
                showToast('Ошибка блокировки', 'error');
            }
        }).always(function() { $btn.prop('disabled', false); });
    });

    $(document).on('click', '#do-blocked-bulk', function() {
        var action = $('#blocked-bulk-action').val();
        if (action !== 'unblock' && action !== 'whitelist') {
            showToast('Выберите действие из списка', 'info');
            return;
        }
        var selected = $('input[name="blocked_check[]"]:checked').map(function() { return $(this).val(); }).get();
        if (!selected.length) {
            showToast('Выберите хотя бы одну запись', 'info');
            return;
        }

        var confirmText = action === 'whitelist'
            ? 'Добавить выбранные записи (' + selected.length + ' шт.) в белый список и разблокировать?'
            : 'Разблокировать выбранные записи (' + selected.length + ' шт.)?';
        if (!confirm(confirmText)) return;

        var ajaxAction = action === 'whitelist' ? 'asb_quick_add_whitelist' : 'asb_batch_unblock_ip';
        var $container = $('#blocked-ips-table-container').css('opacity', '0.5');

        postAction(ajaxAction, { ips: selected }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Действие выполнено', 'success');
                fetchBlockedIps(blockedState.page, blockedState.search, blockedState.per_page);
            } else {
                showToast('Ошибка выполнения массового действия', 'error');
                $container.css('opacity', '1');
            }
        }).fail(function() {
            showToast('Ошибка обращения к серверу', 'error');
            $container.css('opacity', '1');
        });
    });

    $('#asb-export-btn').on('click', function(e) {
        e.preventDefault();
        var format = $('#asb-export-format').val() || 'txt';
        var scope  = $('#asb-export-scope').val() || 'all_local';
        var url    = asb_ajax.ajax_url
            + '?action=asb_export_blocked_ips'
            + '&format=' + encodeURIComponent(format)
            + '&scope=' + encodeURIComponent(scope)
            + '&nonce=' + encodeURIComponent(asb_ajax.nonce);
        showToast('Подготовка выгрузки (' + format.toUpperCase() + ')...', 'info');
        window.location.href = url;
    });

    /* ============================================================
       Batch Manual Block (Progress Bar)
    ============================================================ */
    $('#asb_manual_block_form').on('submit', function(e) {
        e.preventDefault();

        var rawText = $('#manual_block_ip').val() || '';
        var reason  = $('#block_reason').val() || '';
        var lines   = rawText.split(/[\n,]+/).map(function(s) { return s.trim(); }).filter(Boolean);

        if (!lines.length) {
            showToast('Введите хотя бы один IP / CIDR / ASN', 'info');
            return;
        }
        if (!confirm('Заблокировать ' + lines.length + ' записей?')) return;

        var $form    = $(this).addClass('asb-working');
        var $wrapper = $('#asb-progress-wrapper').slideDown(150);
        var $bar     = $('#asb-progress-bar').css('width', '0%');
        var $text    = $('#asb-progress-text');
        var $log     = $('#asb-process-log').html('<div>Начало обработки...</div>');
        var total    = lines.length;

        function processNext(index) {
            if (index >= total) {
                $bar.css('width', '100%');
                $text.text('100% (Готово)');
                $log.append('<div><strong>Обработка завершена!</strong></div>');
                $form.removeClass('asb-working');
                $('#manual_block_ip').val('');
                showToast('Массовая блокировка завершена (' + total + ')', 'success');
                fetchBlockedIps(1, blockedState.search, blockedState.per_page);
                return;
            }

            var ip      = lines[index];
            var percent = Math.round((index / total) * 100);
            $bar.css('width', percent + '%');
            $text.text(percent + '% (' + (index + 1) + '/' + total + ')');

            postAction('asb_batch_block_ip', { ip: ip, reason: reason }).done(function(response) {
                if (response && response.success) {
                    $log.append('<div class="log-success">✓ ' + escapeHtml(response.data.message) + '</div>');
                } else {
                    var msg = (response && response.data && response.data.message) ? response.data.message : 'Ошибка';
                    $log.append('<div class="log-error">✗ ' + escapeHtml(msg) + '</div>');
                }
                $log.scrollTop($log[0].scrollHeight);
                processNext(index + 1);
            }).fail(function() {
                $log.append('<div class="log-error">✗ Ошибка сети: ' + escapeHtml(ip) + '</div>');
                processNext(index + 1);
            });
        }

        processNext(0);
    });

    /* ============================================================
       History Modal
    ============================================================ */
    var $modal        = $('#history-modal');
    var $modalIp      = $('#modal-ip');
    var $modalContent = $('#modal-history-content');

    $(document).on('click', '.view-history-btn', function() {
        var ip = $(this).data('ip');
        $modalIp.text(ip);
        $modalContent.html('<p><span class="asb-spinner"></span> Загрузка...</p>');
        $modal.fadeIn(150);

        postAction('asb_get_block_history', { ip: ip }).done(function(resp) {
            if (resp && resp.success && resp.data && resp.data.length) {
                var rows = resp.data.map(function(row) {
                    var ua      = row.user_agent || '';
                    var uaShort = ua.length > 50 ? ua.substring(0, 50) + '...' : ua;
                    return '<tr>' +
                        '<td>' + escapeHtml(row.attempt_time) + '</td>' +
                        '<td>' + escapeHtml(row.username) + '</td>' +
                        '<td title="' + escapeHtml(ua) + '">' + escapeHtml(uaShort) + '</td>' +
                        '<td>' + (parseInt(row.blocked, 10) ? '<span class="asb-badge asb-badge-danger">Да</span>' : '<span class="asb-badge asb-badge-muted">Нет</span>') + '</td>' +
                    '</tr>';
                }).join('');
                $modalContent.html('<div class="asb-table-responsive"><table class="asb-table"><thead><tr><th>Время</th><th>Пользователь</th><th>User-Agent</th><th>Блокировка</th></tr></thead><tbody>' + rows + '</tbody></table></div>');
            } else {
                $modalContent.html('<p>История попыток входа для данного IP отсутствует.</p>');
            }
        }).fail(function() {
            $modalContent.html('<p>Ошибка получения истории.</p>');
        });
    });

    $modal.find('.asb-modal-close').on('click', function() { $modal.fadeOut(120); });
    $(window).on('click', function(e) {
        if ($(e.target).is($modal)) $modal.fadeOut(120);
    });

    /* ============================================================
       Whitelist Management
    ============================================================ */
    function fetchWhitelist(page, search) {
        var $container = $('#whitelist-ajax-container');
        if (!$container.length) return;

        whitelistState.page   = page || 1;
        whitelistState.search = typeof search !== 'undefined' ? search : whitelistState.search;
        $container.css('opacity', '0.5');

        postAction('asb_get_whitelist_table', {
            page: whitelistState.page,
            search: whitelistState.search
        }).done(function(res) {
            if (res && res.success) {
                $container.html(res.data.html);
                if (res.data.kpis) updateHeaderKpis(res.data.kpis);
            } else {
                $container.html('<p>Ошибка загрузки.</p>');
            }
        }).fail(function() {
            $container.html('<p>Ошибка сервера.</p>');
        }).always(function() {
            $container.css('opacity', '1');
        });
    }

    $('#asb-whitelist-add-form').on('submit', function(e) {
        e.preventDefault();
        var raw    = ($('#whitelist_ip').val() || '').trim();
        var reason = ($('#whitelist_reason').val() || '').trim();
        if (!raw) {
            showToast('Введите IP, CIDR или ASN', 'info');
            return;
        }
        var ips  = raw.split(/[\n,]+/).map(function(s) { return s.trim(); }).filter(Boolean);
        var $btn = $(this).find('button[type="submit"]').prop('disabled', true);

        postAction('asb_quick_add_whitelist', { ips: ips, reason: reason }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Добавлено в белый список', 'success');
                $('#whitelist_ip').val('');
                $('#whitelist_reason').val('');
                fetchWhitelist(1, whitelistState.search);
            } else {
                showToast((res && res.data && res.data.message) ? res.data.message : 'Некорректный IP/CIDR/ASN', 'error');
            }
        }).fail(function() {
            showToast('Ошибка соединения', 'error');
        }).always(function() { $btn.prop('disabled', false); });
    });

    $(document).on('click', '.whitelist-nav', function(e) {
        e.preventDefault();
        var page = parseInt($(this).data('page'), 10);
        if (page) fetchWhitelist(page, whitelistState.search);
    });

    $('#whitelist-search-btn').on('click', function() {
        fetchWhitelist(1, $('#whitelist-search-input').val());
    });

    $('#whitelist-reset-btn').on('click', function() {
        $('#whitelist-search-input').val('');
        fetchWhitelist(1, '');
    });

    $(document).on('change', '#cb-select-all-whitelist', function() {
        $('input[name="whitelist_check[]"]').prop('checked', $(this).is(':checked'));
    });

    function doBatchRemoveWhitelist(ips) {
        var $container = $('#whitelist-ajax-container').css('opacity', '0.5');
        postAction('asb_batch_remove_whitelist', { ips: ips }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Удалено из белого списка', 'success');
                var page = parseInt($('#whitelist-ajax-container .current-page').first().text(), 10) || 1;
                fetchWhitelist(page, whitelistState.search);
            } else {
                showToast((res && res.data) ? res.data : 'Ошибка удаления', 'error');
                $container.css('opacity', '1');
            }
        }).fail(function() {
            showToast('Ошибка соединения', 'error');
            $container.css('opacity', '1');
        });
    }

    $(document).on('click', '.whitelist-delete-single', function() {
        var ip = $(this).data('ip');
        if (!confirm('Удалить ' + ip + ' из белого списка?')) return;
        doBatchRemoveWhitelist([ip]);
    });

    $(document).on('click', '#do-whitelist-bulk', function() {
        if ($('#whitelist-bulk-action').val() !== 'delete') return;
        var selected = $('input[name="whitelist_check[]"]:checked').map(function() { return $(this).val(); }).get();
        if (!selected.length) {
            showToast('Выберите записи для удаления', 'info');
            return;
        }
        if (!confirm('Удалить ' + selected.length + ' записей из белого списка?')) return;
        doBatchRemoveWhitelist(selected);
    });

    /* ============================================================
       Telegram Test & Instant Daily Report
    ============================================================ */
    $('#asb-telegram-test-btn').on('click', function() {
        var req = postAction('asb_telegram_test', {
            token: $('#telegram_token').val(),
            chat_id: $('#telegram_chat_id').val()
        }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Тестовое сообщение отправлено', 'success');
            } else {
                showToast((res && res.data && res.data.message) ? res.data.message : 'Ошибка отправки в Telegram', 'error');
            }
        }).fail(function() {
            showToast('Ошибка соединения с сервером', 'error');
        });
        withButtonLoading($(this), 'Отправка...', req);
    });

    $('#asb-telegram-daily-now-btn').on('click', function() {
        var req = postAction('asb_telegram_send_daily_now', {
            token: $('#telegram_token').val(),
            chat_id: $('#telegram_chat_id').val()
        }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Ежедневный отчёт отправлен в Telegram', 'success');
                if (res.data.last_report) $('#asb-tg-last-report').text(res.data.last_report);
            } else {
                showToast((res && res.data && res.data.message) ? res.data.message : 'Ошибка отправки отчёта', 'error');
            }
        }).fail(function() {
            showToast('Ошибка соединения с сервером', 'error');
        });
        withButtonLoading($(this), 'Формирование...', req);
    });

    /* ============================================================
       Status Tab Quick Actions
    ============================================================ */
    $(document).on('click', '.asb-status-action-btn', function() {
        var req = postAction('asb_status_quick_action', { op: $(this).data('op') }).done(function(res) {
            if (res && res.success) {
                showToast(res.data.message || 'Операция выполнена', 'success');
            } else {
                showToast((res && res.data && res.data.message) ? res.data.message : 'Ошибка выполнения', 'error');
            }
        }).fail(function() {
            showToast('Ошибка соединения', 'error');
        });
        withButtonLoading($(this), 'Выполняется...', req);
    });

    /* ============================================================
       Embedded Analytics Tab
    ============================================================ */
    function loadAnalyticsTab(force) {
        if (!force && analyticsLoaded) return;

        postAction('asb_get_analytics_data').done(function(res) {
            if (!res || !res.success || !res.data) return;
            analyticsLoaded = true;
            var d = res.data;

            $('#asb-an-total').text(d.total_attacks);
            $('#asb-an-blocked').text(d.blocked_ips_count);
            $('#asb-an-unique').text(d.unique_attackers_count);

            var tbody = (d.type_rows && d.type_rows.length)
                ? d.type_rows.map(function(row) {
                    return '<tr><td>' + escapeHtml(row.label) + '</td><td><strong>' + escapeHtml(row.count) + '</strong></td><td>' + escapeHtml(row.percent) + '%</td></tr>';
                }).join('')
                : '<tr><td colspan="3" style="text-align:center;">Нет данных об атаках</td></tr>';
            $('#asb-an-details-body').html(tbody);

            if (typeof Chart === 'undefined') return;

            var timeCtx = document.getElementById('asb-tab-time-chart');
            if (timeCtx) {
                if (analyticsCharts.time) analyticsCharts.time.destroy();
                analyticsCharts.time = new Chart(timeCtx, {
                    type: 'line',
                    data: {
                        labels: d.day_labels,
                        datasets: [{
                            label: 'Количество атак',
                            data: d.day_values,
                            borderColor: '#2563eb',
                            backgroundColor: 'rgba(37, 99, 235, 0.14)',
                            borderWidth: 2,
                            tension: 0.3,
                            fill: true
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } }
                    }
                });
            }

            var typeCtx = document.getElementById('asb-tab-type-chart');
            if (typeCtx && d.type_labels && d.type_labels.length) {
                if (analyticsCharts.type) analyticsCharts.type.destroy();
                analyticsCharts.type = new Chart(typeCtx, {
                    type: 'doughnut',
                    data: {
                        labels: d.type_labels,
                        datasets: [{
                            data: d.type_values,
                            backgroundColor: ['#dc2626', '#2563eb', '#16a34a', '#d97706', '#7c3aed', '#0891b2', '#db2777'],
                            borderColor: '#ffffff',
                            borderWidth: 2
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: { legend: { position: 'right' } }
                    }
                });
            }
        });
    }

    $('#asb-refresh-analytics-btn').on('click', function() {
        loadAnalyticsTab(true);
        showToast('Аналитика обновлена', 'info');
    });
});
