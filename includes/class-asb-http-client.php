<?php
/**
 * ASB Unified HTTP Client.
 *
 * Унифицирует внешние HTTP-запросы через WordPress HTTP API,
 * устраняя дублирование сырого cURL-кода в ядре и модулях.
 */

defined('ABSPATH') || exit;

class ASB_Http_Client {

    /**
     * Выполняет GET-запрос и возвращает тело ответа при HTTP 200, либо false.
     *
     * @param string $url
     * @param array  $args Дополнительные аргументы wp_remote_get.
     * @return string|false
     */
    public static function get($url, array $args = []) {
        $defaults = [
            'timeout'     => 20,
            'redirection' => 5,
            'sslverify'   => (bool) apply_filters('asb_http_sslverify', false, $url),
            'user-agent'  => 'Mozilla/5.0 (compatible; AdvancedSecurityBlocker/' . ASB_BLOCKER_VERSION . ')',
            'headers'     => [
                'Accept'          => 'text/plain,application/json,text/html,*/*;q=0.8',
                'Accept-Encoding' => 'gzip, deflate',
                'Cache-Control'   => 'no-cache',
            ],
        ];

        $request_args = wp_parse_args($args, $defaults);
        $response     = wp_remote_get($url, $request_args);

        if (!is_wp_error($response) && (int) wp_remote_retrieve_response_code($response) === 200) {
            $body = wp_remote_retrieve_body($response);
            if ($body !== '' && $body !== false) {
                return $body;
            }
        }

        return false;
    }

    /**
     * Выполняет GET-запрос и декодирует JSON-ответ.
     *
     * @param string $url
     * @param array  $args
     * @return array|false
     */
    public static function get_json($url, array $args = []) {
        $body = self::get($url, $args);
        if ($body === false) {
            return false;
        }
        $decoded = json_decode($body, true);
        return is_array($decoded) ? $decoded : false;
    }
}
