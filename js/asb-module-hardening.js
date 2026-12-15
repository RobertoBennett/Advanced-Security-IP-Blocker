/**
 * ASB Module: Hardening, Password Policy, REST API, WAF (вкл. свои правила и модальный справочник) & Settings Import/Export — Admin UI Script.
 */
jQuery(document).ready(function($) {
    'use strict';

    if (typeof asb_ajax === 'undefined' || !$('#tab-hardening').length) {
        return;
    }

    var wafLogLoaded   = false;
    var activeFilter   = 'all';
    var builtinCount   = parseInt($('#asb-waf-total-rules-badge').text(), 10) - parseInt($('#asb-waf-custom-count').text(), 10);
    if (isNaN(builtinCount) || builtinCount < 0) {
        builtinCount = 24;
    }

    function toast(msg, type) {
        if (typeof window.asbShowToast === 'function') {
            window.asbShowToast(msg, type || 'success');
        }
    }

    // Показ/скрытие настроек срока действия пароля
    $('#asbh_pwd_expiry_mode').on('change', function() {
        if ($(this).val() === 'timed') {
            $('#asbh-pwd-expiry-options').slideDown(150);
        } else {
            $('#asbh-pwd-expiry-options').slideUp(150);
        }
    });

    // Конструктор быстрого добавления пользовательского правила WAF
    $('#asbh-custom-add-btn').on('click', function() {
        var target  = ($('#asbh-custom-target').val() || 'all').trim();
        var type    = ($('#asbh-custom-type').val() || 'contains').trim();
        var pattern = ($('#asbh-custom-pattern').val() || '').trim();
        var desc    = ($('#asbh-custom-desc').val() || '').trim();

        if (!pattern) {
            toast('Введите шаблон правила WAF', 'error');
            $('#asbh-custom-pattern').focus();
            return;
        }
        if (pattern.indexOf('|') !== -1 && type === 'contains') {
            toast('Для шаблона со знаком «|» выберите тип «Regex (regex)»', 'info');
            type = 'regex';
            $('#asbh-custom-type').val('regex');
        }
        if (pattern.length > 256) {
            toast('Длина шаблона не должна превышать 256 символов', 'error');
            return;
        }

        var line = target + ' | ' + type + ' | ' + pattern + (desc ? (' | ' + desc) : '');
        var $ta  = $('#asbh_waf_custom_rules');
        var cur  = ($ta.val() || '').replace(/\s+$/, '');
        $ta.val(cur ? (cur + '\n' + line) : line);

        $('#asbh-custom-pattern').val('');
        $('#asbh-custom-desc').val('');
        toast('Правило добавлено в список. Нажмите «Сохранить настройки безопасности и WAF» для применения.', 'info');
    });

    // Быстрый тест произвольной строки против всех правил WAF
    $('#asbh-waf-test-btn').on('click', function() {
        var sample = ($('#asbh-waf-test-sample').val() || '').trim();
        if (!sample) {
            toast('Введите строку для проверки WAF', 'error');
            return;
        }

        var $btn = $(this);
        var $out = $('#asbh-waf-test-result').empty();
        var req  = window.ASBAdmin.post('asb_hardening_test_waf_rule', {
            target:       $('#asbh-waf-test-target').val() || 'uri',
            sample:       sample,
            custom_rules: $('#asbh_waf_custom_rules').val() || ''
        }).done(function(res) {
            if (!res || !res.success) {
                var errMsg = (res && res.data && res.data.message) ? res.data.message : 'Ошибка проверки WAF';
                $out.append($('<div class="asb-alert asb-alert-danger"></div>').text(errMsg));
                return;
            }
            if (!res.data.matched || !res.data.matches || !res.data.matches.length) {
                $out.append($('<div class="asb-alert asb-alert-success"></div>').text('Совпадений не найдено — запрос прошёл бы без блокировки.'));
                return;
            }
            var $box = $('<div class="asb-alert asb-alert-warning"></div>');
            $box.append($('<strong></strong>').text('Сработали правила WAF (' + res.data.matches.length + '):'));
            var $ul = $('<ul style="margin:6px 0 0 18px;"></ul>');
            $.each(res.data.matches, function(_, m) {
                var $li = $('<li></li>');
                $li.append($('<code></code>').text(m.id || ''));
                $li.append(document.createTextNode(' [' + (m.source || '') + '] — ' + (m.title || '') + ' ('));
                $li.append($('<code></code>').text(m.detail || ''));
                $li.append(document.createTextNode(')'));
                $ul.append($li);
            });
            $box.append($ul);
            $out.append($box);
        }).fail(function() {
            toast('Ошибка соединения при тестировании WAF', 'error');
        });

        window.ASBAdmin.withButtonLoading($btn, 'Проверка...', req);
    });

    // Модальное окно со списком всех правил WAF и пояснениями
    var $wafModal = $('#asb-waf-rules-modal');

    function applyWafModalFilters() {
        var q = ($('#asb-waf-modal-search').val() || '').trim().toLowerCase();

        $wafModal.find('.asb-waf-modal-section').each(function() {
            var sec = $(this).data('section');
            if (activeFilter === 'all' || activeFilter === sec) {
                $(this).show();
            } else {
                $(this).hide();
            }
        });

        // Фильтрация встроенных карточек и их подстрок
        $wafModal.find('.asb-waf-group-card').each(function() {
            var $card      = $(this);
            var cardSearch = String($card.attr('data-search') || '');
            if (!q) {
                $card.show();
                $card.find('tbody tr').show();
                return;
            }
            var cardMatches = cardSearch.indexOf(q) !== -1;
            var anyRowMatch = false;
            $card.find('tbody tr').each(function() {
                var rowSearch = String($(this).attr('data-search') || '');
                if (cardMatches || rowSearch.indexOf(q) !== -1) {
                    $(this).show();
                    anyRowMatch = true;
                } else {
                    $(this).hide();
                }
            });
            $card.toggle(cardMatches || anyRowMatch);
        });

        // Фильтрация пользовательских строк
        $wafModal.find('#asb-waf-modal-custom-tbody tr').each(function() {
            var $tr = $(this);
            if ($tr.hasClass('asb-waf-empty-row')) {
                $tr.toggle(!q);
                return;
            }
            var rowSearch = String($tr.attr('data-search') || '');
            $tr.toggle(!q || rowSearch.indexOf(q) !== -1);
        });
    }

    function openWafModal() {
        $wafModal.fadeIn(140);
        $('#asb-waf-modal-search').val('').focus();
        activeFilter = 'all';
        $('.asb-waf-filter-btn').removeClass('asb-btn-primary');
        $('.asb-waf-filter-btn[data-filter="all"]').addClass('asb-btn-primary');
        applyWafModalFilters();
    }

    function closeWafModal() {
        $wafModal.fadeOut(120);
    }

    $('#asb-open-waf-rules-modal').on('click', openWafModal);
    $('#asb-waf-modal-close, #asb-waf-modal-close-footer').on('click', closeWafModal);
    $wafModal.on('click', function(e) {
        if (e.target === this) {
            closeWafModal();
        }
    });
    $(document).on('keydown', function(e) {
        if (e.key === 'Escape' && $wafModal.is(':visible')) {
            closeWafModal();
        }
    });

    $('#asb-waf-modal-search').on('input', applyWafModalFilters);
    $('.asb-waf-filter-btn').on('click', function() {
        activeFilter = $(this).data('filter') || 'all';
        $('.asb-waf-filter-btn').removeClass('asb-btn-primary');
        $(this).addClass('asb-btn-primary');
        applyWafModalFilters();
    });

    // Сохранение всех настроек вкладки Безопасность / WAF
    $('#asb-hardening-form').on('submit', function(e) {
        e.preventDefault();
        var $btn    = $(this).find('button[type="submit"]').first();
        var payload = $(this).serializeArray();
        payload.push({ name: 'action', value: 'asb_hardening_save_settings' });
        payload.push({ name: 'nonce', value: asb_ajax.nonce });

        var req = $.post(asb_ajax.ajax_url, payload, function(res) {
            if (res && res.success) {
                toast(res.data.message || 'Настройки сохранены', 'success');
                if (typeof res.data.custom_rules_count !== 'undefined') {
                    var cnt = parseInt(res.data.custom_rules_count, 10) || 0;
                    $('#asb-waf-custom-count, #asb-waf-modal-custom-count').text(cnt);
                    $('#asb-waf-total-rules-badge').text(builtinCount + cnt);
                }
                if (typeof res.data.custom_rules_html === 'string') {
                    $('#asb-waf-modal-custom-tbody').html(res.data.custom_rules_html);
                }
            } else {
                toast((res && res.data && res.data.message) ? res.data.message : 'Ошибка сохранения настроек', 'error');
            }
        }).fail(function() {
            toast('Ошибка соединения с сервером', 'error');
        });

        window.ASBAdmin.withButtonLoading($btn, 'Сохранение...', req);
    });

    // Загрузка журнала срабатываний WAF
    function loadWafLog() {
        var $cont = $('#asb-waf-log-container').css('opacity', '0.5');
        window.ASBAdmin.post('asb_hardening_get_waf_log').done(function(res) {
            if (res && res.success) {
                wafLogLoaded = true;
                $cont.html(res.data.html);
                $('#asb-waf-log-count').text(res.data.count);
            } else {
                $cont.html('<div class="asb-alert asb-alert-danger">Не удалось загрузить журнал WAF.</div>');
            }
        }).fail(function() {
            toast('Ошибка загрузки журнала WAF', 'error');
        }).always(function() {
            $cont.css('opacity', '1');
        });
    }

    $(document).on('asb:tab-shown', function(e, tabId) {
        if (tabId === 'tab-hardening' && !wafLogLoaded) {
            loadWafLog();
        }
    });

    if ($('#tab-hardening').hasClass('active') && !wafLogLoaded) {
        loadWafLog();
    }

    $('#asb-waf-log-refresh').on('click', loadWafLog);

    $('#asb-waf-log-clear').on('click', function() {
        if (!confirm('Очистить журнал срабатываний WAF?')) {
            return;
        }
        var $btn = $(this).prop('disabled', true);
        window.ASBAdmin.post('asb_hardening_clear_waf_log').done(function(res) {
            if (res && res.success) {
                toast(res.data.message, 'success');
                loadWafLog();
            } else {
                toast('Ошибка очистки журнала WAF', 'error');
            }
        }).always(function() {
            $btn.prop('disabled', false);
        });
    });

    // Экспорт настроек в JSON
    $('#asbh-export-btn').on('click', function() {
        var includeSecrets = $('#asbh-export-secrets').is(':checked') ? '1' : '0';
        var url = asb_ajax.ajax_url
            + '?action=asb_hardening_export_settings'
            + '&include_secrets=' + includeSecrets
            + '&nonce=' + encodeURIComponent(asb_ajax.nonce);
        toast('Формирование JSON-файла настроек...', 'info');
        window.location.href = url;
    });

    // Чтение локального JSON-файла в поле импорта
    $('#asbh-import-file').on('change', function() {
        var file = this.files && this.files[0];
        if (!file) {
            return;
        }
        if (file.size > 524288) {
            toast('Файл слишком большой (максимум 512 КБ)', 'error');
            return;
        }
        var reader = new FileReader();
        reader.onload = function(evt) {
            $('#asbh-import-json').val(String(evt.target.result || ''));
            toast('Файл «' + file.name + '» загружен. Нажмите «Импортировать настройки».', 'info');
        };
        reader.readAsText(file, 'UTF-8');
    });

    // Импорт настроек из JSON
    $('#asbh-import-btn').on('click', function() {
        var jsonText = ($('#asbh-import-json').val() || '').trim();
        if (!jsonText) {
            toast('Выберите JSON-файл или вставьте JSON настроек', 'error');
            return;
        }
        try {
            JSON.parse(jsonText);
        } catch (err) {
            toast('Некорректный синтаксис JSON', 'error');
            return;
        }
        if (!confirm('Импортировать настройки и перезаписать текущие значения плагина?')) {
            return;
        }

        var $btn = $(this);
        var req  = window.ASBAdmin.post('asb_hardening_import_settings', {
            settings_json: jsonText
        }).done(function(res) {
            if (res && res.success) {
                toast(res.data.message, 'success');
            } else {
                toast((res && res.data && res.data.message) ? res.data.message : 'Ошибка импорта настроек', 'error');
            }
        }).fail(function() {
            toast('Ошибка соединения при импорте', 'error');
        });

        window.ASBAdmin.withButtonLoading($btn, 'Импорт...', req);
    });
});
