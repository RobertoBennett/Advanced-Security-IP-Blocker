/**
 * ASB Module: Email & Domain Blocker — Frontend & Registration Live Check.
 * Независимый per-input debounce таймер и передача nonce для защиты от злоупотреблений.
 */
(function() {
    'use strict';
    if (typeof jQuery === 'undefined' || typeof asb_email_front === 'undefined') {
        return;
    }

    jQuery(document).ready(function($) {
        var selectors = '#email, #user_email, .wpcf7-email, input[name="email"], input[type="email"]';

        $(document).on('input', selectors, function() {
            var $input    = $(this);
            var email     = ($input.val() || '').trim();
            var $form     = $input.closest('form');
            var $submit   = $form.find('input[type="submit"], button[type="submit"]');
            var prevTimer = $input.data('asbEmailTimer');

            if (prevTimer) {
                clearTimeout(prevTimer);
            }

            $input.next('.sdb-msg').remove();
            $input.css('border-color', '');

            if (email.length < 5 || email.indexOf('@') === -1 || email.indexOf('.') === -1) {
                $submit.prop('disabled', false).css('opacity', '1');
                return;
            }

            var timer = setTimeout(function() {
                $.post(asb_email_front.ajax_url, {
                    action: 'asb_email_front_check',
                    nonce: asb_email_front.nonce || '',
                    email: email
                }, function(res) {
                    $input.next('.sdb-msg').remove();
                    if (res && res.success === true) {
                        $input.css('border', '1px solid #16a34a');
                        $input.after('<span class="sdb-msg" style="color:#16a34a;font-size:12px;display:block;margin-top:3px;">✅ Email разрешен</span>');
                        $submit.prop('disabled', false).css('opacity', '1');
                    } else if (res && res.success === false) {
                        var msg  = (res.data && res.data.message) ? res.data.message : 'Этот Email запрещен.';
                        var $err = $('<span class="sdb-msg" style="color:#dc2626;font-size:12px;display:block;margin-top:3px;font-weight:bold;"></span>');
                        $err.text('⛔ ' + msg);
                        $input.css('border', '1px solid #dc2626').after($err);
                        $submit.prop('disabled', true).css('opacity', '0.5');
                    }
                });
            }, 550);

            $input.data('asbEmailTimer', timer);
        });
    });
})();
