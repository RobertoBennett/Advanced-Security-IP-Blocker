/**
 * ASB Module: Email & Domain Blocker — Admin UI Script.
 * Вынесен из inline <script> для кеширования браузером и чистоты шаблона.
 */
jQuery(document).ready(function($) {
    'use strict';

    if (typeof asb_ajax === 'undefined' || !$('#tab-email-blocker').length) {
        return;
    }

    var popularDomains = (typeof asb_email_cfg !== 'undefined' && Array.isArray(asb_email_cfg.popular_domains))
        ? asb_email_cfg.popular_domains
        : [];

    function toast(msg, type) {
        if (typeof window.asbShowToast === 'function') {
            window.asbShowToast(msg, type || 'success');
        }
    }

    $('#sdb_mode_strict').on('change', function() {
        var strict = $(this).is(':checked');
        $('#asb-email-mode-banner').toggleClass('asb-alert-warning', strict).toggleClass('asb-alert-info', !strict);
        $('#asb-mode-desc-black').toggle(!strict);
        $('#asb-mode-desc-white').toggle(strict);
    });

    $(document).on('change', '.asb-email-source-cb', function() {
        $(this).closest('.asb-source-card').toggleClass('selected', $(this).is(':checked'));
    });

    $('#asb-email-src-all').on('click', function() {
        $('.asb-email-source-cb').prop('checked', true).trigger('change');
    });

    $('#asb-email-src-rec').on('click', function() {
        $('.asb-email-source-cb').each(function() {
            $(this).prop('checked', String($(this).data('recommended')) === '1').trigger('change');
        });
    });

    $('#asb-email-src-none').on('click', function() {
        $('.asb-email-source-cb').prop('checked', false).trigger('change');
    });

    $('#asb-email-settings-form').on('submit', function(e) {
        e.preventDefault();
        var $btn    = $(this).find('button[type="submit"]').first();
        var payload = $(this).serializeArray();
        payload.push({ name: 'action', value: 'asb_email_save_settings' });
        payload.push({ name: 'nonce', value: asb_ajax.nonce });

        var req = $.post(asb_ajax.ajax_url, payload, function(res) {
            if (res && res.success) {
                toast(res.data.message || 'Настройки сохранены', 'success');
                if (res.data.next_cron) $('#asb-email-next-cron').text(res.data.next_cron);
            } else {
                toast((res && res.data && res.data.message) ? res.data.message : 'Ошибка сохранения', 'error');
            }
        }).fail(function() {
            toast('Ошибка соединения с сервером', 'error');
        });

        window.ASBAdmin.withButtonLoading($btn, 'Сохранение...', req);
    });

    function updateEmailLists(singleSource, $btn) {
        var selected = $('.asb-email-source-cb:checked').map(function() { return $(this).val(); }).get();
        if (!singleSource && !selected.length) {
            toast('Выберите хотя бы один источник доменов', 'info');
            return;
        }

        var req = window.ASBAdmin.post('asb_email_update_lists', {
            single_source: singleSource || '',
            sources: selected
        }, { timeout: 120000 }).done(function(res) {
            if (res && res.success) {
                toast(res.data.message || 'Базы обновлены', 'success');
                $('#sdb_ext_enabled').prop('checked', true);
                if (typeof res.data.total_count !== 'undefined') $('#asb-email-ext-count').text(res.data.total_count);
                if (res.data.last_update) $('#asb-email-ext-updated').text(res.data.last_update);
                if (res.data.next_cron) $('#asb-email-next-cron').text(res.data.next_cron);
                if (res.data.source_stats) {
                    Object.keys(res.data.source_stats).forEach(function(k) {
                        var st    = res.data.source_stats[k];
                        var $card = $('.asb-source-card[data-email-source="' + k + '"]');
                        if ($card.length && st) {
                            $card.find('.asb-email-src-count').text((st.count || 0) + ' дом.');
                            $card.find('.asb-email-src-updated').text(st.updated || 'Никогда');
                        }
                    });
                }
                if (res.data.log_lines) {
                    window.asbRenderLogBox($('#asb-email-log-box'), res.data.log_lines);
                }
            } else {
                toast((res && res.data && res.data.message) ? res.data.message : 'Ошибка загрузки', 'error');
                if (res && res.data && res.data.log_lines) {
                    window.asbRenderLogBox($('#asb-email-log-box'), res.data.log_lines);
                }
            }
        }).fail(function() {
            toast('Ошибка сети или превышен таймаут', 'error');
        });

        window.ASBAdmin.withButtonLoading($btn, 'Загрузка...', req);
    }

    $('#asb-email-update-all-btn').on('click', function() {
        updateEmailLists('', $(this));
    });

    $(document).on('click', '.asb-email-update-single', function() {
        var src = $(this).data('source');
        var $cb = $('.asb-email-source-cb[value="' + src + '"]');
        if ($cb.length && !$cb.is(':checked')) $cb.prop('checked', true).trigger('change');
        updateEmailLists(src, $(this));
    });

    $('#asb-email-clear-ext-btn').on('click', function() {
        if (!confirm('Очистить локальный кеш внешних баз E-mail доменов?')) return;
        var $btn = $(this).prop('disabled', true);
        window.ASBAdmin.post('asb_email_clear_lists').done(function(res) {
            if (res && res.success) {
                toast(res.data.message, 'success');
                $('#asb-email-ext-count').text('0');
                $('.asb-email-src-count').text('0 дом.');
            }
        }).always(function() { $btn.prop('disabled', false); });
    });

    $('#asb-email-load-popular').on('click', function() {
        var $ta      = $('#asb-email-area-white');
        var existing = ($ta.val() || '').split('\n').map(function(s) { return s.trim().toLowerCase(); }).filter(Boolean);
        popularDomains.forEach(function(d) {
            if (existing.indexOf(d.toLowerCase()) === -1) existing.push(d);
        });
        $ta.val(existing.join('\n'));
        toast('Популярные почтовые домены добавлены в поле', 'info');
    });

    $('.asb-email-save-list-btn').on('click', function() {
        var $btn = $(this);
        var type = $btn.data('type');
        var req  = window.ASBAdmin.post('asb_email_save_list', {
            list_type: type,
            data: $('#asb-email-area-' + type).val()
        }).done(function(res) {
            if (res && res.success) {
                toast(res.data.message, 'success');
            } else {
                toast('Ошибка сохранения списка', 'error');
            }
        }).fail(function() {
            toast('Ошибка соединения', 'error');
        });
        window.ASBAdmin.withButtonLoading($btn, 'Сохранение...', req);
    });

    $('#asb-email-test-btn').on('click', function() {
        var email = ($('#asb-email-test-input').val() || '').trim();
        if (!email) {
            toast('Введите E-mail для проверки', 'info');
            return;
        }
        var $res = $('#asb-email-test-result').html('<span class="asb-spinner"></span> Проверка...');
        window.ASBAdmin.post('asb_email_test_address', { email: email }).done(function(r) {
            if (r && r.success && r.data) {
                if (r.data.allowed) {
                    $res.css('color', '#16a34a').text('✅ ' + r.data.reason);
                } else {
                    $res.css('color', '#dc2626').text('⛔ ' + r.data.reason);
                }
            } else {
                $res.css('color', '#dc2626').text('Ошибка проверки');
            }
        });
    });
});
