<?php
/**
 * ASB REST API Endpoints (`asb/v1`).
 */

defined('ABSPATH') || exit;

class ASB_REST_API {

    /** @var Advanced_Security_Blocker */
    private $plugin;

    public function __construct(Advanced_Security_Blocker $plugin) {
        $this->plugin = $plugin;
    }

    public function register_routes() {
        $permission = static function () {
            return current_user_can('manage_options');
        };
        $non_empty_string = static function ($param) {
            return is_string($param) && trim($param) !== '';
        };

        register_rest_route('asb/v1', '/block', [
            'methods'             => 'POST',
            'callback'            => [$this, 'block_ip'],
            'permission_callback' => $permission,
            'args'                => [
                'target' => ['required' => true, 'validate_callback' => $non_empty_string],
                'reason' => ['required' => false, 'default' => 'REST API', 'sanitize_callback' => 'sanitize_text_field'],
            ],
        ]);

        register_rest_route('asb/v1', '/unblock', [
            'methods'             => 'POST',
            'callback'            => [$this, 'unblock_ip'],
            'permission_callback' => $permission,
            'args'                => [
                'target' => ['required' => true, 'validate_callback' => $non_empty_string],
            ],
        ]);

        register_rest_route('asb/v1', '/list', [
            'methods'             => 'GET',
            'callback'            => [$this, 'list_ips'],
            'permission_callback' => $permission,
        ]);
    }

    public function block_ip(WP_REST_Request $request) {
        $target = (string) $request->get_param('target');
        $reason = (string) $request->get_param('reason');

        $ok = $this->plugin->block_ip_address($target, 'REST API: ' . $reason, 0);
        if (!$ok) {
            return new WP_REST_Response([
                'success' => false,
                'message' => sprintf('Некорректный формат цели: %s', $target),
            ], 400);
        }

        return new WP_REST_Response([
            'success' => true,
            'message' => sprintf('IP/ASN %s заблокирован.', $target),
            'log'     => $this->plugin->log,
        ], 200);
    }

    public function unblock_ip(WP_REST_Request $request) {
        $target = (string) $request->get_param('target');
        $this->plugin->unblock_ip_address($target, 'REST API');

        return new WP_REST_Response([
            'success' => true,
            'message' => sprintf('IP %s разблокирован.', $target),
            'log'     => $this->plugin->log,
        ], 200);
    }

    public function list_ips(WP_REST_Request $request) {
        $list = ASB_IP_Helper::parse_lines($this->plugin->get_current_ips());
        return new WP_REST_Response([
            'success'     => true,
            'blocked_ips' => $list,
            'count'       => count($list),
        ], 200);
    }
}
