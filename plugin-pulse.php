<?php
/*
 * Plugin Name: Plugin Pulse
 * Description: Multisite Plugin Deployer — Quét & kích hoạt lại plugin trên toàn bộ sites trong mạng. Chạy migration, cập nhật database chỉ với 1 click.
 * Version:     1.0.0
 * Author:      TGS Team
 * License:     GPL-2.0+
 * Network:     true
 */

if (!defined('ABSPATH')) exit;

/* ------------------------------------------------------------------ */
/*  Multisite check                                                    */
/* ------------------------------------------------------------------ */
if (!is_multisite()) {
    add_action('admin_notices', function () {
        echo '<div class="notice notice-error"><p><strong>Plugin Pulse</strong> yêu cầu WordPress Multisite.</p></div>';
    });
    return;
}

/* ================================================================== */
/*  MAIN CLASS                                                         */
/* ================================================================== */
final class Plugin_Pulse {

    const NONCE  = 'plugin_pulse_nonce';
    const VER    = '1.0.0';

    private static ?self $inst = null;

    public static function boot(): void {
        if (!self::$inst) self::$inst = new self();
    }

    private function __construct() {
        add_action('network_admin_menu', [$this, 'menu']);
        add_action('wp_ajax_pp_get_sites',      [$this, 'ajax_get_sites']);
        add_action('wp_ajax_pp_refresh_site',   [$this, 'ajax_refresh_site']);
        add_action('wp_ajax_pp_network_toggle', [$this, 'ajax_network_toggle']);

        // Internal loopback endpoint — runs activation in the target blog's own context
        // so that PHP constants (table prefixes etc.) are defined correctly.
        add_action('wp_ajax_pp_internal_activate',        [$this, 'ajax_internal_activate']);
        add_action('wp_ajax_nopriv_pp_internal_activate', [$this, 'ajax_internal_activate']);
    }

    /* ─── Menu ─────────────────────────────────────────────────── */

    public function menu(): void {
        add_menu_page(
            'Plugin Pulse',
            'Plugin Pulse',
            'manage_network_plugins',
            'plugin-pulse',
            [$this, 'render_page'],
            'dashicons-update-alt',
            2
        );
    }

    /* ─── Helpers ──────────────────────────────────────────────── */

    private function guard(): void {
        check_ajax_referer(self::NONCE, '_nonce');
        if (!current_user_can('manage_network_plugins')) {
            wp_send_json_error(['message' => 'Không có quyền'], 403);
        }
    }

    /**
     * Resolve preferred scheme for internal loopback requests.
     * Handles reverse-proxy setups where HTTPS may come via forwarded header.
     */
    private function detect_request_scheme(): string {
        $forwarded = strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''));
        if ($forwarded === 'https') {
            return 'https';
        }

        return is_ssl() ? 'https' : 'http';
    }

    /**
     * Build a concise, human-readable HTTP error from loopback response.
     */
    private function build_loopback_error_message(int $code, $body, string $raw_body): string {
        if (is_array($body) && isset($body['data']['message']) && $body['data']['message'] !== '') {
            return (string) $body['data']['message'];
        }

        if ($code >= 300 && $code < 400) {
            return 'Loopback bị chuyển hướng (' . $code . '). Có thể do HTTP/HTTPS chưa đồng bộ.';
        }

        if (!is_array($body)) {
            $snippet = trim(wp_strip_all_tags($raw_body));
            if ($snippet !== '') {
                if (function_exists('mb_substr')) {
                    $snippet = mb_substr($snippet, 0, 160);
                } else {
                    $snippet = substr($snippet, 0, 160);
                }
                return 'Phản hồi không phải JSON (HTTP ' . $code . '): ' . $snippet;
            }

            return 'Phản hồi không phải JSON (HTTP ' . $code . '). Kiểm tra redirect/WAF/HTTPS.';
        }

        return 'HTTP ' . $code;
    }

    /**
     * Decode loopback JSON safely, stripping UTF-8 BOM and invisible prefix bytes.
     */
    private function decode_loopback_json(string $raw_body): ?array {
        // Remove UTF-8 BOM if present.
        if (strncmp($raw_body, "\xEF\xBB\xBF", 3) === 0) {
            $raw_body = substr($raw_body, 3);
        }

        // Remove any remaining non-printable prefix chars before JSON payload.
        $clean = preg_replace('/^[\x00-\x1F\x7F\x{FEFF}]+/u', '', $raw_body);
        if (!is_string($clean)) {
            $clean = $raw_body;
        }

        $decoded = json_decode($clean, true);
        return is_array($decoded) ? $decoded : null;
    }

    /* ─── AJAX: list site IDs ──────────────────────────────────── */

    public function ajax_get_sites(): void {
        $this->guard();
        $sites = get_sites([
            'number'   => 0,
            'archived' => 0,
            'spam'     => 0,
            'deleted'  => 0,
            'orderby'  => 'id',
            'order'    => 'ASC',
        ]);
        $list = [];
        foreach ($sites as $s) {
            switch_to_blog($s->blog_id);
            $list[] = [
                'id'   => (int) $s->blog_id,
                'name' => get_bloginfo('name') ?: ('#' . $s->blog_id),
                'url'  => $s->domain . $s->path,
            ];
            restore_current_blog();
        }
        wp_send_json_success(['sites' => $list]);
    }

    /* ─── AJAX: refresh one site (loopback to target blog) ────── */

    public function ajax_refresh_site(): void {
        $this->guard();

        $blog_id = intval(wp_unslash($_POST['blog_id'] ?? 0));
        $plugin  = sanitize_text_field(wp_unslash($_POST['plugin'] ?? ''));
        $mode    = sanitize_text_field(wp_unslash($_POST['mode']   ?? 'activate'));

        if (!$blog_id || !$plugin) {
            wp_send_json_error(['message' => 'Thiếu tham số']);
        }
        if (!in_array($mode, ['activate', 'deactivate', 'both'], true)) {
            wp_send_json_error(['message' => 'Mode không hợp lệ']);
        }

        // Validate plugin path (prevent path traversal)
        $real = realpath(WP_PLUGIN_DIR . '/' . $plugin);
        if (!$real || strpos($real, realpath(WP_PLUGIN_DIR)) !== 0) {
            wp_send_json_error(['message' => 'Plugin không tồn tại']);
        }

        // Get target blog info & admin-ajax URL
        $preferred_scheme = $this->detect_request_scheme();

        switch_to_blog($blog_id);
        $blog_name = get_bloginfo('name') ?: ('#' . $blog_id);
        $ajax_url  = set_url_scheme(admin_url('admin-ajax.php'), $preferred_scheme);
        restore_current_blog();

        // ── Loopback HTTP request to target blog ──
        // This ensures WordPress boots in the target blog's own context,
        // so PHP constants (table prefixes, plugin dir, etc.) are defined
        // correctly for that blog — fixing migration issues in multisite.
        $token = wp_generate_password(64, false, false);
        $key   = 'pp_act_' . md5($blog_id . '|' . $plugin);
        set_site_transient($key, $token, 120);

        $request_args = [
            'body' => [
                'action'   => 'pp_internal_activate',
                'plugin'   => $plugin,
                'mode'     => $mode,
                'blog_id'  => $blog_id,
                'pp_token' => $token,
            ],
            // Kích hoạt + chạy migration + dbDelta ~60 bảng có thể mất vài phút
            // trên DB lớn. 60s là quá sát -> cURL error 28. Cho phép override.
            'timeout'   => (int) apply_filters('pp_activate_loopback_timeout', 300, $plugin, $blog_id, $mode),
            'sslverify' => false,
            'redirection' => 0,
            'headers'   => [
                'Accept' => 'application/json',
            ],
            'blocking'  => true,
        ];

        $response = wp_remote_post($ajax_url, $request_args);

        // Retry with HTTPS when site settings still return HTTP URL after SSL migration.
        if (!is_wp_error($response) && strpos($ajax_url, 'http://') === 0) {
            $first_code = (int) wp_remote_retrieve_response_code($response);
            $first_raw  = wp_remote_retrieve_body($response);
            $first_json = $this->decode_loopback_json((string) $first_raw);
            $should_retry_https = ($first_code >= 300 && $first_code < 400) || !is_array($first_json);

            if ($should_retry_https) {
                $https_url = set_url_scheme($ajax_url, 'https');
                if ($https_url !== $ajax_url) {
                    $retry = wp_remote_post($https_url, $request_args);
                    if (!is_wp_error($retry)) {
                        $response = $retry;
                    }
                }
            }
        }

        // Clean up transient on failure
        if (is_wp_error($response)) {
            delete_site_transient($key);
            wp_send_json_error([
                'blog_id'   => $blog_id,
                'blog_name' => $blog_name,
                'message'   => 'Loopback failed: ' . $response->get_error_message(),
            ]);
            return;
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        $raw_body = wp_remote_retrieve_body($response);
        $body = $this->decode_loopback_json((string) $raw_body);

        if ($code === 200 && !empty($body['success'])) {
            wp_send_json_success([
                'blog_id'   => $blog_id,
                'blog_name' => $blog_name,
            ]);
        } else {
            wp_send_json_error([
                'blog_id'   => $blog_id,
                'blog_name' => $blog_name,
                'message'   => $this->build_loopback_error_message($code, $body, (string) $raw_body),
            ]);
        }
    }

    /* ─── AJAX: internal activation on target blog ─────────────── */

    public function ajax_internal_activate(): void {
        // Authenticate via one-time token (stored in network-wide transient)
        $token   = sanitize_text_field($_POST['pp_token'] ?? '');
        $blog_id = intval($_POST['blog_id'] ?? 0);
        $plugin  = sanitize_text_field(wp_unslash($_POST['plugin'] ?? ''));
        $mode    = sanitize_text_field(wp_unslash($_POST['mode']   ?? 'activate'));

        if (!$blog_id || !$plugin || !$token) {
            wp_send_json_error(['message' => 'Thiếu tham số']);
        }

        $key    = 'pp_act_' . md5($blog_id . '|' . $plugin);
        $stored = get_site_transient($key);
        if (!$stored || !hash_equals($stored, $token)) {
            wp_send_json_error(['message' => 'Token không hợp lệ'], 403);
        }
        delete_site_transient($key);

        if (!in_array($mode, ['activate', 'deactivate', 'both'], true)) {
            wp_send_json_error(['message' => 'Mode không hợp lệ']);
        }

        $real = realpath(WP_PLUGIN_DIR . '/' . $plugin);
        if (!$real || strpos($real, realpath(WP_PLUGIN_DIR)) !== 0) {
            wp_send_json_error(['message' => 'Plugin không tồn tại']);
        }

        ob_start();
        try {
            include_once $real;

            if ($mode === 'deactivate' || $mode === 'both') {
                do_action('deactivate_' . $plugin, false);
            }
            if ($mode === 'activate' || $mode === 'both') {
                do_action('activate_' . $plugin, false);
            }
        } catch (\Throwable $e) {
            ob_end_clean();
            wp_send_json_error(['message' => $e->getMessage()]);
            return;
        }
        ob_end_clean();

        wp_send_json_success(['blog_id' => $blog_id]);
    }

    /* ─── AJAX: network activate / deactivate ──────────────────── */

    public function ajax_network_toggle(): void {
        $this->guard();

        $plugin = sanitize_text_field(wp_unslash($_POST['plugin'] ?? ''));
        $toggle = sanitize_text_field(wp_unslash($_POST['toggle'] ?? ''));

        if (!$plugin || !in_array($toggle, ['activate', 'deactivate'], true)) {
            wp_send_json_error(['message' => 'Tham số không hợp lệ']);
        }

        if ($toggle === 'activate') {
            $r = activate_plugin($plugin, '', true);
            if (is_wp_error($r)) {
                wp_send_json_error(['message' => $r->get_error_message()]);
            }
        } else {
            deactivate_plugins($plugin, false, true);
        }

        wp_send_json_success(['toggle' => $toggle]);
    }

    /* ================================================================ */
    /*  RENDER PAGE                                                      */
    /* ================================================================ */

    public function render_page(): void {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $all_plugins    = get_plugins();
        $network_active = get_site_option('active_sitewide_plugins', []);
        $nonce          = wp_create_nonce(self::NONCE);
        $site_count     = (int) get_sites(['number' => 0, 'count' => true, 'archived' => 0, 'spam' => 0, 'deleted' => 0]);

        // Sort: network-active first, then alphabetical
        uksort($all_plugins, function ($a, $b) use ($network_active) {
            $aActive = isset($network_active[$a]) ? 0 : 1;
            $bActive = isset($network_active[$b]) ? 0 : 1;
            if ($aActive !== $bActive) return $aActive - $bActive;
            return strcasecmp($a, $b);
        });

        /* ─── CSS ─────────────────────────────────────────── */ ?>
        <style>
        /* Layout */
        .pp-desc { color:#666; margin:4px 0 0; font-size:12px; }
        .pp-badge { display:inline-block; padding:3px 10px; border-radius:12px; font-size:11px; font-weight:600; }
        .pp-badge-on  { background:#e3f2fd; color:#1565c0; }
        .pp-badge-off { background:#f5f5f5; color:#999; }
        .pp-actions { display:flex; gap:6px; flex-wrap:wrap; }

        /* Search */
        #pp-search { width:300px; margin-bottom:12px; }

        /* Modal overlay */
        .pp-overlay {
            position:fixed; inset:0; background:rgba(0,0,0,.55);
            z-index:100050; display:flex; align-items:center; justify-content:center;
        }
        .pp-modal {
            background:#fff; border-radius:10px; width:94%; max-width:780px;
            max-height:85vh; display:flex; flex-direction:column;
            box-shadow:0 12px 48px rgba(0,0,0,.35);
        }
        .pp-modal-head {
            display:flex; justify-content:space-between; align-items:center;
            padding:18px 24px; border-bottom:1px solid #e0e0e0;
        }
        .pp-modal-head h2 { margin:0; font-size:17px; }
        .pp-modal-body { padding:20px 24px; overflow-y:auto; flex:1; }
        .pp-modal-foot {
            padding:14px 24px; border-top:1px solid #e0e0e0;
            display:flex; justify-content:space-between; align-items:center;
        }

        /* Options row */
        .pp-opts { display:flex; gap:20px; flex-wrap:wrap; align-items:center; margin-bottom:16px; }
        .pp-opts label { font-size:13px; font-weight:500; }
        .pp-opts select { min-width:160px; }

        /* Progress */
        .pp-progress-wrap { margin:12px 0; }
        .pp-progress-track {
            height:26px; background:#eee; border-radius:13px; overflow:hidden; position:relative;
        }
        .pp-progress-fill {
            height:100%; background:linear-gradient(90deg,#2196F3,#21CBF3);
            border-radius:13px; transition:width .3s; min-width:0;
        }
        .pp-progress-fill.done { background:linear-gradient(90deg,#43a047,#66bb6a); }
        .pp-progress-fill.has-errors { background:linear-gradient(90deg,#ef6c00,#ffa726); }
        .pp-progress-text {
            position:absolute; inset:0; display:flex; align-items:center; justify-content:center;
            font-size:12px; font-weight:600; color:#333; pointer-events:none;
        }

        /* Stats */
        .pp-stats { display:flex; gap:18px; font-size:13px; margin:8px 0; flex-wrap:wrap; }
        .pp-stats span { display:inline-flex; align-items:center; gap:4px; }
        .pp-stat-ok   { color:#2e7d32; }
        .pp-stat-fail { color:#c62828; }
        .pp-stat-time { color:#555; }

        /* Log */
        .pp-log {
            max-height:280px; overflow-y:auto; background:#1a1a2e; color:#ccc;
            font-family:Consolas,Monaco,'Courier New',monospace; font-size:12px;
            padding:12px 14px; border-radius:8px; margin-top:12px;
            line-height:1.6;
        }
        .pp-log:empty::before { content:'Nhấn "Bắt đầu" để bắt đầu quét...'; color:#666; }
        .pp-log .ok   { color:#66bb6a; }
        .pp-log .err  { color:#ef5350; }
        .pp-log .info { color:#64b5f6; }
        .pp-log .warn { color:#ffa726; }

        /* Buttons */
        .pp-btn-refresh { white-space:nowrap; }
        .pp-btn-net     { white-space:nowrap; }

        /* Column widths */
        .pp-table .col-name    { width:40%; }
        .pp-table .col-ver     { width:8%; }
        .pp-table .col-status  { width:14%; }
        .pp-table .col-actions { width:38%; }

        /* Site picker */
        .pp-site-picker { margin-bottom:16px; border:1px solid #ddd; border-radius:8px; overflow:hidden; }
        .pp-site-head {
            display:flex; align-items:center; gap:10px; padding:10px 14px;
            background:#f8f9fa; border-bottom:1px solid #ddd; flex-wrap:wrap;
        }
        .pp-site-head input[type=search] { flex:1; min-width:160px; }
        .pp-site-head .pp-sel-btns { display:flex; gap:6px; }
        .pp-site-head .pp-sel-btns button { font-size:12px; padding:2px 10px; }
        .pp-site-head .pp-sel-info { font-size:12px; color:#666; margin-left:auto; }
        .pp-site-list {
            max-height:220px; overflow-y:auto; padding:6px 14px;
        }
        .pp-site-list label {
            display:flex; align-items:center; gap:8px; padding:4px 0;
            font-size:13px; cursor:pointer; border-bottom:1px solid #f0f0f0;
        }
        .pp-site-list label:last-child { border-bottom:0; }
        .pp-site-list label:hover { background:#f5f8ff; }
        .pp-site-list .pp-site-id { color:#999; font-size:11px; min-width:36px; }
        .pp-site-list .pp-site-name { font-weight:500; }
        .pp-site-list .pp-site-url { color:#888; font-size:11px; margin-left:auto; }
        .pp-site-list label.hidden { display:none; }
        .pp-site-loading { padding:20px; text-align:center; color:#999; }
        </style>

        <?php /* ─── HTML ─────────────────────────────────────── */ ?>
        <div class="wrap">
            <h1 class="wp-heading-inline">
                <span class="dashicons dashicons-update-alt" style="font-size:26px;vertical-align:middle;margin-right:6px;color:#2196F3;"></span>
                Plugin Pulse
            </h1>
            <p class="description">
                Quét &amp; kích hoạt lại plugin trên toàn bộ <strong><?php echo intval($site_count); ?></strong> website trong mạng multisite.
                Phù hợp khi cần chạy migration, tạo bảng hoặc cập nhật cấu trúc database.
            </p>
            <hr class="wp-header-end">

            <input type="search" id="pp-search" class="regular-text" placeholder="🔍 Tìm plugin...">

            <table class="wp-list-table widefat fixed striped pp-table">
                <thead>
                    <tr>
                        <th class="col-name">Plugin</th>
                        <th class="col-ver">Version</th>
                        <th class="col-status">Trạng thái</th>
                        <th class="col-actions">Thao tác</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($all_plugins as $file => $info):
                        $is_net = isset($network_active[$file]);
                        $is_net_only = !empty($info['Network']); // plugin header: Network: true
                    ?>
                    <tr data-plugin="<?php echo esc_attr($file); ?>" data-name="<?php echo esc_attr($info['Name']); ?>">
                        <td class="col-name">
                            <strong><?php echo esc_html($info['Name']); ?></strong>
                            <p class="pp-desc"><?php echo esc_html(wp_trim_words($info['Description'] ?? '', 20)); ?></p>
                        </td>
                        <td class="col-ver"><?php echo esc_html($info['Version'] ?? '—'); ?></td>
                        <td class="col-status">
                            <?php if ($is_net): ?>
                                <span class="pp-badge pp-badge-on">Network Active</span>
                            <?php else: ?>
                                <span class="pp-badge pp-badge-off">Chưa kích hoạt</span>
                            <?php endif; ?>
                        </td>
                        <td class="col-actions">
                            <div class="pp-actions">
                                <button type="button"
                                    class="button button-primary pp-btn-refresh"
                                    data-plugin="<?php echo esc_attr($file); ?>"
                                    data-name="<?php echo esc_attr($info['Name']); ?>"
                                    title="Quét & kích hoạt lại trên toàn bộ sites"
                                >
                                    <span class="dashicons dashicons-update" style="vertical-align:middle;font-size:16px;"></span>
                                    Quét Sites
                                </button>

                                <?php if ($is_net): ?>
                                    <button type="button"
                                        class="button pp-btn-net"
                                        data-plugin="<?php echo esc_attr($file); ?>"
                                        data-toggle="deactivate"
                                        title="Hủy kích hoạt trên toàn bộ Network"
                                    >Hủy Network</button>
                                <?php else: ?>
                                    <button type="button"
                                        class="button pp-btn-net"
                                        data-plugin="<?php echo esc_attr($file); ?>"
                                        data-toggle="activate"
                                        title="Kích hoạt chung trên Network"
                                    >Kích hoạt Network</button>
                                <?php endif; ?>
                            </div>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>

        <?php /* ─── MODAL ────────────────────────────────────── */ ?>
        <div id="ppOverlay" class="pp-overlay" style="display:none">
            <div class="pp-modal">
                <div class="pp-modal-head">
                    <h2><span class="dashicons dashicons-update-alt" style="color:#2196F3;margin-right:6px;"></span> Quét: <span id="ppTitle"></span></h2>
                    <button type="button" id="ppClose" class="button">&times; Đóng</button>
                </div>
                <div class="pp-modal-body">

                    <div class="pp-site-picker" id="ppSitePicker">
                        <div class="pp-site-head">
                            <input type="search" id="ppSiteSearch" class="regular-text" placeholder="🔍 Tìm site...">
                            <div class="pp-sel-btns">
                                <button type="button" class="button button-small" id="ppSelAll">Chọn tất cả</button>
                                <button type="button" class="button button-small" id="ppSelNone">Bỏ chọn</button>
                            </div>
                            <span class="pp-sel-info">Đã chọn: <b id="ppSelCount">0</b></span>
                        </div>
                        <div class="pp-site-list" id="ppSiteList">
                            <div class="pp-site-loading">⏳ Đang tải danh sách sites...</div>
                        </div>
                    </div>

                    <div class="pp-opts" id="ppOpts">
                        <label>Chế độ:
                            <select id="ppMode">
                                <option value="activate" selected>Kích hoạt — Chạy migration / tạo bảng</option>
                                <option value="both">Hủy → Kích hoạt (full refresh)</option>
                                <option value="deactivate">Chỉ hủy kích hoạt hooks</option>
                            </select>
                        </label>
                        <label>Đồng thời:
                            <select id="ppConc">
                                <option value="1">1</option>
                                <option value="3" selected>3</option>
                                <option value="5">5</option>
                                <option value="10">10</option>
                            </select>
                        </label>
                    </div>

                    <div class="pp-progress-wrap">
                        <div class="pp-progress-track">
                            <div class="pp-progress-fill" id="ppBar" style="width:0"></div>
                            <div class="pp-progress-text" id="ppBarText">0 / 0</div>
                        </div>
                    </div>

                    <div class="pp-stats">
                        <span class="pp-stat-ok">✓ Thành công: <b id="ppOk">0</b></span>
                        <span class="pp-stat-fail">✗ Lỗi: <b id="ppFail">0</b></span>
                        <span class="pp-stat-time">⏱ <span id="ppTime">0s</span></span>
                    </div>

                    <div class="pp-log" id="ppLog"></div>
                </div>
                <div class="pp-modal-foot">
                    <div>
                        <button type="button" id="ppStart" class="button button-primary button-hero">▶ Bắt đầu</button>
                        <button type="button" id="ppStop" class="button" style="display:none">⏹ Dừng</button>
                        <button type="button" id="ppRetry" class="button" style="display:none">🔄 Thử lại site lỗi</button>
                    </div>
                    <span id="ppSiteCount" style="color:#888;font-size:13px"></span>
                </div>
            </div>
        </div>

        <?php /* ─── JS ───────────────────────────────────────── */ ?>
        <script>
        (function () {
            'use strict';

            const AJAX = <?php echo wp_json_encode(admin_url('admin-ajax.php')); ?>;
            const NONCE = <?php echo wp_json_encode($nonce); ?>;

            /* ── helpers ──────────────────────────────────────── */

            async function ppAjax(action, data = {}) {
                const fd = new FormData();
                fd.append('action', action);
                fd.append('_nonce', NONCE);
                for (const [k, v] of Object.entries(data)) fd.append(k, String(v));
                const res = await fetch(AJAX, { method: 'POST', body: fd });
                if (!res.ok) throw new Error('HTTP ' + res.status);
                return res.json();
            }

            const $ = s => document.querySelector(s);
            const $$ = s => document.querySelectorAll(s);

            /* ── state ────────────────────────────────────────── */

            let running    = false;
            let stopped    = false;
            let curPlugin  = '';
            let failedIds  = [];
            let timerRef   = null;
            let startTime  = 0;
            let allSites   = [];  // [{id, name, url}]
            let sitesReady = false;

            /* ── DOM refs ─────────────────────────────────────── */

            const overlay     = $('#ppOverlay');
            const elTitle     = $('#ppTitle');
            const elBar       = $('#ppBar');
            const elBarTxt    = $('#ppBarText');
            const elLog       = $('#ppLog');
            const elOk        = $('#ppOk');
            const elFail      = $('#ppFail');
            const elTime      = $('#ppTime');
            const elCount     = $('#ppSiteCount');
            const btnStart    = $('#ppStart');
            const btnStop     = $('#ppStop');
            const btnRetry    = $('#ppRetry');
            const btnClose    = $('#ppClose');
            const elOpts      = $('#ppOpts');
            const elSiteList  = $('#ppSiteList');
            const elSiteSearch = $('#ppSiteSearch');
            const elSelCount  = $('#ppSelCount');

            /* ── table search ─────────────────────────────────── */

            $('#pp-search').addEventListener('input', function () {
                const q = this.value.toLowerCase();
                $$('.pp-table tbody tr').forEach(tr => {
                    const name = (tr.dataset.name || '').toLowerCase();
                    const plugin = (tr.dataset.plugin || '').toLowerCase();
                    tr.style.display = (name.includes(q) || plugin.includes(q)) ? '' : 'none';
                });
            });

            /* ── site picker ───────────────────────────────── */

            function renderSites(sites) {
                allSites = sites;
                elSiteList.innerHTML = '';
                sites.forEach(s => {
                    const lbl = document.createElement('label');
                    lbl.dataset.id = s.id;
                    lbl.dataset.search = (s.name + ' ' + s.url + ' ' + s.id).toLowerCase();
                    lbl.innerHTML = '<input type="checkbox" value="' + s.id + '" checked>' +
                        '<span class="pp-site-id">#' + s.id + '</span>' +
                        '<span class="pp-site-name">' + s.name.replace(/</g,'&lt;') + '</span>' +
                        '<span class="pp-site-url">' + s.url.replace(/</g,'&lt;') + '</span>';
                    elSiteList.appendChild(lbl);
                });
                updateSelCount();
            }

            function getSelectedIds() {
                return [...elSiteList.querySelectorAll('input[type=checkbox]:checked')]
                    .map(cb => parseInt(cb.value, 10));
            }

            function updateSelCount() {
                const count = getSelectedIds().length;
                elSelCount.textContent = count;
                elCount.textContent = count + ' / ' + allSites.length + ' sites';
            }

            // Search
            elSiteSearch.addEventListener('input', function () {
                const q = this.value.toLowerCase();
                elSiteList.querySelectorAll('label').forEach(lbl => {
                    lbl.classList.toggle('hidden', q && !lbl.dataset.search.includes(q));
                });
            });

            // Select all / none
            $('#ppSelAll').addEventListener('click', () => {
                elSiteList.querySelectorAll('label:not(.hidden) input').forEach(cb => cb.checked = true);
                updateSelCount();
            });
            $('#ppSelNone').addEventListener('click', () => {
                elSiteList.querySelectorAll('input').forEach(cb => cb.checked = false);
                updateSelCount();
            });

            // Update count on change
            elSiteList.addEventListener('change', updateSelCount);

            // Load sites (cached)
            async function loadSites() {
                if (sitesReady) return;
                elSiteList.innerHTML = '<div class="pp-site-loading">⏳ Đang tải danh sách sites...</div>';
                try {
                    const r = await ppAjax('pp_get_sites');
                    if (r.success && r.data?.sites?.length) {
                        renderSites(r.data.sites);
                        sitesReady = true;
                    } else {
                        elSiteList.innerHTML = '<div class="pp-site-loading" style="color:#c00">Không tải được danh sách sites!</div>';
                    }
                } catch (e) {
                    elSiteList.innerHTML = '<div class="pp-site-loading" style="color:#c00">Lỗi: ' + e.message + '</div>';
                }
            }

            /* ── modal open / close ───────────────────────────── */

            function openModal(plugin, name) {
                curPlugin = plugin;
                failedIds = [];
                elTitle.textContent = name;
                elLog.innerHTML = '';
                elOk.textContent = '0';
                elFail.textContent = '0';
                elTime.textContent = '0s';
                elBar.style.width = '0';
                elBar.className = 'pp-progress-fill';
                elBarTxt.textContent = '0 / 0';
                btnStart.style.display = '';
                btnStart.textContent = '▶ Bắt đầu';
                btnStop.style.display = 'none';
                btnRetry.style.display = 'none';
                btnStart.disabled = false;
                elOpts.style.opacity = '1';
                elOpts.style.pointerEvents = '';
                elSiteSearch.value = '';
                overlay.style.display = 'flex';
                loadSites();
                // Re-check all if previously loaded
                if (sitesReady) {
                    elSiteList.querySelectorAll('input').forEach(cb => cb.checked = true);
                    elSiteList.querySelectorAll('label').forEach(l => l.classList.remove('hidden'));
                    updateSelCount();
                }
            }

            function closeModal() {
                if (running) {
                    if (!confirm('Quá trình đang chạy. Bạn có chắc muốn đóng?')) return;
                    stopped = true;
                }
                overlay.style.display = 'none';
                clearInterval(timerRef);
            }

            /* ── log ──────────────────────────────────────────── */

            function addLog(cls, msg) {
                const d = document.createElement('div');
                d.className = cls;
                d.textContent = msg;
                elLog.appendChild(d);
                elLog.scrollTop = elLog.scrollHeight;
            }

            /* ── timer ────────────────────────────────────────── */

            function fmtTime(ms) {
                const s = Math.floor(ms / 1000);
                return s >= 60 ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : s + 's';
            }

            function startTimer() {
                startTime = Date.now();
                timerRef = setInterval(() => {
                    elTime.textContent = fmtTime(Date.now() - startTime);
                }, 500);
            }

            function stopTimer() { clearInterval(timerRef); }

            /* ── progress ─────────────────────────────────────── */

            function updateProgress(done, total, ok, fail) {
                const pct = total > 0 ? Math.round(done / total * 100) : 0;
                elBar.style.width = pct + '%';
                elBarTxt.textContent = done + ' / ' + total + '  (' + pct + '%)';
                elOk.textContent = ok;
                elFail.textContent = fail;
            }

            /* ── core: process sites ──────────────────────────── */

            async function processSites(siteIds) {
                const mode = $('#ppMode').value;
                const conc = parseInt($('#ppConc').value, 10) || 3;
                const queue = [...siteIds];
                const total = siteIds.length;
                let done = 0, ok = 0, fail = 0;

                running = true;
                stopped = false;
                failedIds = [];
                btnStart.style.display = 'none';
                btnRetry.style.display = 'none';
                btnStop.style.display = '';
                elOpts.style.opacity = '.5';
                elOpts.style.pointerEvents = 'none';

                addLog('info', '▶ Bắt đầu quét ' + total + ' sites (đồng thời: ' + conc + ', chế độ: ' + mode + ') ...');
                startTimer();
                updateProgress(0, total, 0, 0);

                async function worker() {
                    while (queue.length > 0 && !stopped) {
                        const bid = queue.shift();
                        try {
                            const r = await ppAjax('pp_refresh_site', { blog_id: bid, plugin: curPlugin, mode });
                            done++;
                            if (r.success) {
                                ok++;
                                addLog('ok', '  ✓ #' + bid + ' ' + (r.data.blog_name || ''));
                            } else {
                                fail++;
                                failedIds.push(bid);
                                addLog('err', '  ✗ #' + bid + ' — ' + (r.data?.message || 'Lỗi không xác định'));
                            }
                        } catch (e) {
                            done++;
                            fail++;
                            failedIds.push(bid);
                            addLog('err', '  ✗ #' + bid + ' — ' + e.message);
                        }
                        updateProgress(done, total, ok, fail);
                    }
                }

                const workers = [];
                for (let i = 0; i < Math.min(conc, total); i++) workers.push(worker());
                await Promise.all(workers);

                stopTimer();
                running = false;

                // Final UI
                btnStop.style.display = 'none';
                elOpts.style.opacity = '1';
                elOpts.style.pointerEvents = '';

                const elapsed = fmtTime(Date.now() - startTime);

                if (stopped) {
                    addLog('warn', '⏹ Đã dừng. Hoàn thành ' + done + '/' + total + ' (' + elapsed + ')');
                    elBar.classList.add('has-errors');
                } else if (fail > 0) {
                    addLog('warn', '⚠ Hoàn tất: ' + ok + ' thành công, ' + fail + ' lỗi (' + elapsed + ')');
                    elBar.classList.add('has-errors');
                    btnRetry.style.display = '';
                } else {
                    addLog('info', '🎉 Hoàn tất ' + ok + '/' + total + ' sites thành công! (' + elapsed + ')');
                    elBar.classList.add('done');
                }

                btnStart.textContent = '▶ Chạy lại';
                btnStart.style.display = '';
            }

            /* ── event: refresh button ────────────────────────── */

            $$('.pp-btn-refresh').forEach(btn => {
                btn.addEventListener('click', () => {
                    openModal(btn.dataset.plugin, btn.dataset.name);
                });
            });

            /* ── event: network toggle ────────────────────────── */

            $$('.pp-btn-net').forEach(btn => {
                btn.addEventListener('click', async () => {
                    const plugin = btn.dataset.plugin;
                    const toggle = btn.dataset.toggle;
                    const label  = toggle === 'activate'
                        ? 'Kích hoạt plugin này trên toàn bộ Network?'
                        : '⚠️ Hủy kích hoạt plugin này trên TOÀN BỘ Network?\nTất cả websites sẽ bị ảnh hưởng!';

                    if (!confirm(label)) return;

                    btn.disabled = true;
                    btn.textContent = '...';

                    try {
                        const r = await ppAjax('pp_network_toggle', { plugin, toggle });
                        if (r.success) {
                            location.reload();
                        } else {
                            alert('Lỗi: ' + (r.data?.message || 'Không xác định'));
                            btn.disabled = false;
                            btn.textContent = toggle === 'activate' ? 'Kích hoạt Network' : 'Hủy Network';
                        }
                    } catch (e) {
                        alert('Lỗi: ' + e.message);
                        btn.disabled = false;
                    }
                });
            });

            /* ── event: modal buttons ─────────────────────────── */

            btnClose.addEventListener('click', closeModal);
            overlay.addEventListener('click', (e) => { if (e.target === overlay) closeModal(); });

            btnStop.addEventListener('click', () => {
                stopped = true;
                btnStop.disabled = true;
                btnStop.textContent = 'Đang dừng...';
                addLog('warn', '⏳ Đang chờ các request hiện tại hoàn thành...');
            });

            btnStart.addEventListener('click', async () => {
                const selected = getSelectedIds();
                if (!selected.length) {
                    alert('Vui lòng chọn ít nhất 1 site!');
                    return;
                }

                btnStart.disabled = true;
                elLog.innerHTML = '';
                failedIds = [];
                elBar.className = 'pp-progress-fill';

                addLog('info', '⏳ Chuẩn bị quét ' + selected.length + ' sites đã chọn...');
                await processSites(selected);

                btnStart.disabled = false;
            });

            btnRetry.addEventListener('click', async () => {
                if (!failedIds.length) return;
                addLog('info', '🔄 Thử lại ' + failedIds.length + ' site lỗi...');
                const retryIds = [...failedIds];
                await processSites(retryIds);
            });

        })();
        </script>
        <?php
    }
}

/* Boot */
Plugin_Pulse::boot();
