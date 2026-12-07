<?php
/**
 * Plugin Name: Candid Mail Monitor
 * Description: Reports mail send results without collecting email content.
 * Version: 1.0.0
 * Requires PHP: 8.2
 */

namespace Candid\MailMonitor;

defined('ABSPATH') || exit;

const OPTION = 'candid_mail_monitor';
const DELIVERY = 'candid_mail_monitor_deliver';

function settings(): array
{
    return get_option(OPTION, []) + ['url' => '', 'site' => '', 'key' => ''];
}

function ready(array $settings): bool
{
    $scheme = wp_parse_url($settings['url'], PHP_URL_SCHEME);
    $local = defined('CANDID_MONITOR_LOCAL_TEST') && CANDID_MONITOR_LOCAL_TEST
        && $scheme === 'http' && wp_parse_url($settings['url'], PHP_URL_HOST) === '127.0.0.1';
    return ($scheme === 'https' || $local) && preg_match('/^[a-z0-9][a-z0-9_-]{0,63}$/D', $settings['site'])
        && strlen($settings['key']) >= 32;
}

function deliver(array $event, int $attempt = 0): bool
{
    $config = settings();
    $body = wp_json_encode($event);
    if (!ready($config) || !$body || $event['site'] !== $config['site']) {
        return false;
    }
    $time = (string) time();
    $args = [
        'body' => $body, 'timeout' => 3, 'redirection' => 0, 'limit_response_size' => 2048,
        'headers' => [
            'Content-Type' => 'application/json',
            'X-Monitor-Time' => $time,
            'X-Monitor-Signature' => hash_hmac('sha256', $time . "\n" . $body, $config['key']),
        ],
    ];
    $url = add_query_arg('event', '1', $config['url']);
    $response = defined('CANDID_MONITOR_LOCAL_TEST') && CANDID_MONITOR_LOCAL_TEST && str_starts_with($config['url'], 'http://127.0.0.1:')
        ? wp_remote_post($url, $args)
        : wp_safe_remote_post($url, $args);
    $status = (int) wp_remote_retrieve_response_code($response);
    $reply = json_decode(wp_remote_retrieve_body($response), true);
    if ($status >= 200 && $status < 300 && ($reply['id'] ?? '') === $event['id']) {
        return true;
    }
    if ($attempt < 4 && ($status === 0 || $status === 429 || $status >= 500)) {
        wp_schedule_single_event(time() + 60 * (2 ** $attempt), DELIVERY, [$event, $attempt + 1]);
    }
    return false;
}
add_action(DELIVERY, __NAMESPACE__ . '\\deliver', 10, 2);

function event(string $result, bool $test = false): array
{
    return [
        'id' => wp_generate_uuid4(), 'site' => settings()['site'], 'result' => $result,
        'time' => (int) floor(microtime(true) * 1000), 'test' => $test,
    ];
}

final class Observer
{
    private array $seen = [];
    private array $events = [];

    // Correlate vendor and core signals from a single mail call without seeing mail arguments.
    // The stack depth also distinguishes another wp_mail() call made inside a mail hook.
    private function depth(): int
    {
        $depth = 0;
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
            if ($frame['function'] === 'wp_mail' && !isset($frame['class'])) {
                ++$depth;
            }
        }
        return $depth;
    }

    public function start(array $value): array
    {
        unset($this->seen[$this->depth()]);
        return $value;
    }

    public function report(string $result, bool $vendor = false): void
    {
        if (!ready(settings())) {
            return;
        }
        $depth = $this->depth();
        if ($depth && isset($this->seen[$depth])) {
            // A confirmed successful vendor fallback takes precedence over an earlier failure.
            if ($vendor && $result === 'YES') {
                $this->events[$this->seen[$depth]]['result'] = 'YES';
            }
            return;
        }
        if ($depth) {
            $this->seen[$depth] = count($this->events);
        }
        $this->events[] = event($result);
    }

    public function flush(): void
    {
        foreach ($this->events as $index => $event) {
            // Keep the initiating request bounded. Larger bursts go through the WordPress scheduler.
            if ($index >= 2) {
                wp_schedule_single_event(time() + 1, DELIVERY, [$event, 0]);
                continue;
            }
            try {
                deliver($event);
            } catch (\Throwable) {
                wp_schedule_single_event(time() + 60, DELIVERY, [$event, 1]);
            }
        }
    }
}

$observer = new Observer();
add_filter('wp_mail', [$observer, 'start'], PHP_INT_MIN);
add_action('wp_mail_smtp_mailcatcher_send_failed', fn() => $observer->report('NO', true), 10, 0);
add_action('wp_mail_smtp_mailcatcher_smtp_send_after', static function ($sent) use ($observer): void {
    if ($sent === true) {
        $observer->report('YES', true);
    }
}, 10, 1);
add_action('wp_mail_smtp_mailcatcher_send_after', static function ($mailer) use ($observer): void {
    if (is_object($mailer) && is_callable([$mailer, 'is_email_sent']) && $mailer->is_email_sent() === true) {
        $observer->report('YES', true);
    }
}, 10, 1);
add_action('wp_mail_failed', fn() => $observer->report('NO'), 10, 0);
add_action('wp_mail_succeeded', fn() => $observer->report('YES'), 10, 0);
add_action('shutdown', [$observer, 'flush']);

add_action('admin_menu', static function (): void {
    add_options_page('Mail Monitor', 'Mail Monitor', 'manage_options', 'candid-mail-monitor', __NAMESPACE__ . '\\screen');
});

function screen(): void
{
    if (!current_user_can('manage_options')) {
        return;
    }
    $config = settings();
    $notice = [
        'saved' => 'Connection settings saved.',
        'invalid' => 'Enter a valid HTTPS endpoint, site ID, and connection key.',
        'test' => 'Sandbox failure reported. Check the dashboard and the sandbox inbox.',
        'unreachable' => 'The dashboard did not acknowledge the sandbox test. Check the site ID, key, and endpoint.',
    ][sanitize_key($_GET['monitor_notice'] ?? '')] ?? '';
    ?>
    <div class="wrap">
    <h1>Mail Monitor</h1>
    <p>Send only this site’s mail results to the shared dashboard.</p>
    <?php if ($notice): ?><div class="notice notice-info"><p><?php echo esc_html($notice); ?></p></div><?php endif; ?>
    <?php if (!function_exists('wp_mail_smtp')): ?><div class="notice notice-warning"><p>Activate WP Mail SMTP to monitor its mail connections.</p></div><?php endif; ?>
    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
    <?php wp_nonce_field('candid_mail_monitor'); ?>
    <input type="hidden" name="action" value="candid_mail_monitor">
    <table class="form-table"><tbody>
    <tr><th><label for="monitor_url">Dashboard URL</label></th><td><input class="regular-text" type="url" id="monitor_url" name="url" required value="<?php echo esc_attr($config['url']); ?>"></td></tr>
    <tr><th><label for="monitor_site">Site ID</label></th><td><input class="regular-text" id="monitor_site" name="site" required pattern="[a-z0-9][a-z0-9_\-]{0,63}" value="<?php echo esc_attr($config['site']); ?>"></td></tr>
    <tr><th><label for="monitor_key">Connection key</label></th><td><input class="regular-text" type="password" autocomplete="new-password" id="monitor_key" name="key" placeholder="<?php echo $config['key'] ? 'Leave blank to keep current key' : 'Enter site connection key'; ?>"></td></tr>
    </tbody></table>
    <p><button class="button button-primary" name="operation" value="save">Save settings</button></p>
    </form>
    <?php if (ready($config)): ?>
    <h2>Sandbox test</h2>
    <p>Block one synthetic WordPress email and send the failure alert to the sandbox recipients configured on the dashboard. Regular site mail continues as usual.</p>
    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
    <?php wp_nonce_field('candid_mail_monitor'); ?>
    <input type="hidden" name="action" value="candid_mail_monitor">
    <button class="button" name="operation" value="test">Simulate mail failure</button>
    </form>
    <?php endif; ?>
    </div>
    <?php
}

add_action('admin_post_candid_mail_monitor', static function (): void {
    if (!current_user_can('manage_options')) {
        wp_die('Access denied.', '', ['response' => 403]);
    }
    check_admin_referer('candid_mail_monitor');
    $result = 'invalid';
    $operation = sanitize_key($_POST['operation'] ?? '');
    if ($operation === 'save') {
        $config = [
            'url' => esc_url_raw(wp_unslash($_POST['url'] ?? '')),
            'site' => sanitize_key(wp_unslash($_POST['site'] ?? '')),
            'key' => trim(wp_unslash($_POST['key'] ?? '')) ?: settings()['key'],
        ];
        if (ready($config)) {
            update_option(OPTION, $config, false);
            $result = 'saved';
        }
    } elseif ($operation === 'test' && ready(settings())) {
        $block = static fn() => false;
        add_filter('pre_wp_mail', $block, PHP_INT_MAX, 0);
        try {
            $sent = wp_mail('sandbox@example.test', 'Mail Monitor sandbox test', '');
        } finally {
            remove_filter('pre_wp_mail', $block, PHP_INT_MAX);
        }
        $result = $sent === false && deliver(event('NO', true)) ? 'test' : 'unreachable';
    }
    wp_safe_redirect(add_query_arg(['page' => 'candid-mail-monitor', 'monitor_notice' => $result], admin_url('options-general.php')));
    exit;
});
