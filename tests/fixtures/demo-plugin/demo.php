<?php
/**
 * Plugin Name: Demo Authz Fixtures
 * Description: Synthetic cases used to smoke-test AuthzLens rules.
 */

// 1) NONCE_ONLY: nonce is verified, capability is not.
add_action('wp_ajax_demo_save_setting', function () {
    check_ajax_referer('demo_save', 'nonce');
    update_option('demo_setting', $_POST['value']);
    wp_die('ok');
});

// 2) NO_GATE: any logged-in user, not even a nonce.
add_action('wp_ajax_demo_delete_logs', 'demo_delete_logs');
function demo_delete_logs() {
    global $wpdb;
    $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}demo_logs");
    wp_send_json_success();
}

// 3) NO_GATE + public (nopriv).
add_action('wp_ajax_nopriv_demo_ping', 'demo_ping');
function demo_ping() {
    update_option('demo_last_ping', sanitize_text_field($_REQUEST['ip']));
    echo 'pong';
}

// 4) ROLE_CONFUSION: role name passed to current_user_can().
function demo_current_user_role() {
    $user = wp_get_current_user();
    return $user->roles ? $user->roles[0] : '';
}
add_action('wp_ajax_demo_reset_token', function () {
    $role = demo_current_user_role();
    if (current_user_can($role) || $role === 'administrator') {
        delete_option('demo_api_token');
    }
});

// 5) GUARDED: should not be reported.
add_action('wp_ajax_demo_guarded', function () {
    check_ajax_referer('demo_guarded', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_die('nope', 403);
    }
    update_option('demo_guarded', 1);
});

// 6) Guarded through a helper function.
function demo_require_admin() {
    if (!current_user_can('manage_options')) {
        wp_die('nope', 403);
    }
}
add_action('admin_post_demo_helper', function () {
    demo_require_admin();
    update_option('demo_helper', 'yes');
});

// 7) REDIRECT_NO_EXIT: header() without exit.
function demo_redirect_bug() {
    if (empty($_GET['ok'])) {
        header('Location: ' . admin_url('admin.php?page=demo'));
    }
    update_option('demo_after_redirect', 'written');
}
add_action('admin_init', 'demo_redirect_bug');