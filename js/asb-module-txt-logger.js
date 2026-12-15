/**
 * ASB Module: Simple TXT IP Logger — Admin UI Script.
 * Вынесен из inline <script> для кеширования браузером и чистоты шаблона.
 */
jQuery(document).ready(function($) {
    'use strict';

    if (typeof asb_ajax === 'undefined' || !$('#tab-txt-logger').length) {
        return;
    }

    var stlLoaded = false;

    function toast(msg, type) {
        if (typeof window.asbShowToast === 'function') {
            window.asbShowToast(msg, type || 'success');
        }
    }

    function loadStlLogs() {
        var $cont = $('#asb-stl-table-container').css('opacity', '0.5');
        window.ASBAdmin.post('asb_stl_get_logs', {
            limit: $('#asb-stl-limit').val() || 100,
            search: $('#asb-stl-search').val() || ''
        }).done(function(res) {
            if (res && res.success) {
                stlLoaded = true;
                $cont.html(res.data.html);
                $('#asb-stl-file-size').text(res.data.file_size);
                $('#asb-stl-total-lines').text(res.data.total_lines);
            } else {
                $cont.html('<div class="asb-alert asb-alert-danger">Ошибка чтения файла логов.</div>');
            }
        }).fail(function() {
            toast('Ошибка соединения с сервером', 'error');
        }).always(function() {
            $cont.css('opacity', '1');
        });
    }

    $(document).on('asb:tab-shown', function(e, tabId) {
        if (tabId === 'tab-txt-logger') {
            loadStlLogs();
        }
    });

    if ($('#tab-txt-logger').hasClass('active') && !stlLoaded) {
        loadStlLogs();
    }

    $('#asb-stl-refresh-btn').on('click', loadStlLogs);
    $('#asb-stl-limit').on('change', loadStlLogs);
    $('#asb-stl-search').on('keydown', function(e) {
        if (e.key === 'Enter') {
            e.preventDefault();
            loadStlLogs();
        }
    });

    $('#asb-stl-add-my-ip').on('click', function() {
        var ip    = asb_ajax.current_user_ip;
        var $ta   = $('#stl_excluded_ips');
        var lines = ($ta.val() || '').split('\n').map(function(s) { return s.trim(); }).filter(Boolean);
        if (ip && lines.indexOf(ip) === -1) {
            lines.push(ip);
            $ta.val(lines.join('\n'));
            toast('IP ' + ip + ' добавлен в поле исключений', 'info');
        } else {
            toast('IP ' + ip + ' уже есть в исключениях', 'info');
        }
    });

    $('#asb-stl-settings-form').on('submit', function(e) {
        e.preventDefault();
        var $btn    = $(this).find('button[type="submit"]').first();
        var payload = $(this).serializeArray();
        payload.push({ name: 'action', value: 'asb_stl_save_settings' });
        payload.push({ name: 'nonce', value: asb_ajax.nonce });

        var req = $.post(asb_ajax.ajax_url, payload, function(res) {
            if (res && res.success) {
                toast(res.data.message, 'success');
            } else {
                toast('Ошибка сохранения настроек', 'error');
            }
        }).fail(function() {
            toast('Ошибка соединения', 'error');
        });

        window.ASBAdmin.withButtonLoading($btn, 'Сохранение...', req);
    });

    $(document).on('click', '.asb-stl-exclude-btn', function() {
        var ip = $(this).data('ip');
        if (!ip || !confirm('Добавить ' + ip + ' в исключения логгера?')) return;
        window.ASBAdmin.post('asb_stl_exclude_ip', { ip: ip }).done(function(res) {
            if (res && res.success) {
                toast(res.data.message, 'success');
                if (typeof res.data.excluded !== 'undefined') {
                    $('#stl_excluded_ips').val(res.data.excluded);
                }
            } else {
                toast('Ошибка добавления в исключения', 'error');
            }
        });
    });

    $('#asb-stl-clear-btn').on('click', function() {
        if (!confirm('Очистить весь файл зашифрованных логов визитов?')) return;
        var $btn = $(this).prop('disabled', true);
        window.ASBAdmin.post('asb_stl_clear_logs').done(function(res) {
            if (res && res.success) {
                toast(res.data.message, 'success');
                loadStlLogs();
            } else {
                toast('Ошибка очистки логов', 'error');
            }
        }).always(function() { $btn.prop('disabled', false); });
    });

    $('.asb-stl-export-btn').on('click', function() {
        var fmt = $(this).data('format') || 'txt';
        var url = asb_ajax.ajax_url
            + '?action=asb_stl_export_logs'
            + '&format=' + encodeURIComponent(fmt)
            + '&limit=' + encodeURIComponent($('#asb-stl-limit').val() || 1000)
            + '&search=' + encodeURIComponent($('#asb-stl-search').val() || '')
            + '&nonce=' + encodeURIComponent(asb_ajax.nonce);
        toast('Выгрузка логов (' + fmt.toUpperCase() + ')...', 'info');
        window.location.href = url;
    });
});
