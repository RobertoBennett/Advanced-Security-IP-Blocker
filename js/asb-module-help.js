/**
 * ASB Module: Help Tab — Live Search, Accordion Controls & Quick Tab Jump.
 */
jQuery(document).ready(function($) {
    'use strict';

    if (!$('#tab-help').length) {
        return;
    }

    var $cards = $('#asb-help-sections .asb-help-card');
    var $toc   = $('#asb-help-toc .asb-help-toc-link');
    var $count = $('#asb-help-count');
    var $empty = $('#asb-help-empty');

    // Поиск по всем категориям справки
    $('#asb-help-search').on('input', function() {
        var q       = ($(this).val() || '').trim().toLowerCase();
        var visible = 0;

        $cards.each(function() {
            var $card = $(this);
            var hay   = String($card.attr('data-search') || '');
            var match = !q || hay.indexOf(q) !== -1;
            $card.toggle(match);
            if (match) {
                visible++;
                if (q) {
                    $card.prop('open', true);
                }
            }
            var id = $card.attr('id');
            $toc.filter('[data-target="' + id + '"]').toggle(match);
        });

        $count.text(visible);
        $empty.toggle(visible === 0);
    });

    // Развернуть / свернуть все разделы
    $('#asb-help-expand-all').on('click', function() {
        $cards.filter(':visible').prop('open', true);
    });

    $('#asb-help-collapse-all').on('click', function() {
        $cards.prop('open', false);
    });

    // Плавный переход к разделу из оглавления
    $toc.on('click', function(e) {
        e.preventDefault();
        var targetId = $(this).data('target');
        var $el      = $('#' + targetId);
        if (!$el.length) {
            return;
        }
        $el.prop('open', true);
        $('html, body').animate({
            scrollTop: Math.max(0, $el.offset().top - 48)
        }, 220);
    });

    // Быстрый переход к соответствующей вкладке настроек плагина
    $(document).on('click', '.asb-help-jump-tab', function() {
        var tabId = $(this).data('jump-tab');
        if (!tabId) {
            return;
        }
        var $tabBtn = $('.asb-tab-btn[data-tab="' + tabId + '"]').first();
        if ($tabBtn.length) {
            $tabBtn.trigger('click');
            $('html, body').animate({ scrollTop: 0 }, 180);
        }
    });
});
