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

function provision(): void
{
    if (ready(settings()) || get_transient('candid_mail_monitor_provisioning')) {
        return;
    }
    $url = defined('CANDID_MONITOR_URL') ? (string) CANDID_MONITOR_URL : '';
    $token = defined('CANDID_MONITOR_REGISTRATION_TOKEN') ? (string) CANDID_MONITOR_REGISTRATION_TOKEN : '';
    if (!ready(['url' => $url, 'site' => 'registration', 'key' => $token])) {
        return;
    }
    set_transient('candid_mail_monitor_provisioning', 1, 60);
    $option = 'candid_mail_monitor_enrollment';
    add_option($option, [
        'id' => 'wp-' . str_replace('-', '', wp_generate_uuid4()),
        'key' => bin2hex(random_bytes(32)),
    ], '', false);
    ['id' => $id, 'key' => $key] = get_option($option);
    $name = sanitize_text_field((string) get_bloginfo('name')) ?: $id;
    $name = wp_check_invalid_utf8(substr($name, 0, 100)) ?: $id;
    $endpoint = add_query_arg('register', '1', $url);
    $args = [
        'body' => wp_json_encode(['site' => $id, 'name' => $name, 'key' => $key]),
        'timeout' => 3,
        'redirection' => 0,
        'limit_response_size' => 2048,
        'headers' => ['Content-Type' => 'application/json', 'X-Monitor-Registration' => $token],
    ];
    $response = defined('CANDID_MONITOR_LOCAL_TEST') && CANDID_MONITOR_LOCAL_TEST && str_starts_with($url, 'http://127.0.0.1:')
        ? wp_remote_post($endpoint, $args)
        : wp_safe_remote_post($endpoint, $args);
    $reply = json_decode(wp_remote_retrieve_body($response), true);
    if (wp_remote_retrieve_response_code($response) === 200 && ($reply['site'] ?? null) === $id) {
        update_option(OPTION, ['url' => $url, 'site' => $id, 'key' => $key], false);
        delete_transient('candid_mail_monitor_provisioning');
    }
}
register_activation_hook(__FILE__, __NAMESPACE__ . '\\provision');
add_action('admin_init', static function (): void {
    if (current_user_can('manage_options')) {
        provision();
    }
});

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

    public function report(string $result, bool $vendor = false, ?array $failure = null): void
    {
        if (!ready(settings())) {
            return;
        }
        $depth = $this->depth();
        if ($depth && isset($this->seen[$depth])) {
            // A confirmed successful vendor fallback takes precedence over an earlier failure.
            if ($vendor && $result === 'YES') {
                $this->events[$this->seen[$depth]]['result'] = 'YES';
                unset($this->events[$this->seen[$depth]]['failure']);
            } elseif ($failure && $this->events[$this->seen[$depth]]['result'] === 'NO') {
                $this->events[$this->seen[$depth]]['failure'] = $failure;
            }
            return;
        }
        if ($depth) {
            $this->seen[$depth] = count($this->events);
        }
        $event = event($result);
        if ($result === 'NO') {
            $event['failure'] = $failure ?? ['source' => 'wp-mail-smtp', 'code' => null];
        }
        $this->events[] = $event;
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
add_action('wp_mail_failed', static function (\WP_Error $error) use ($observer): void {
    $data = $error->get_error_data();
    $code = is_array($data) ? ($data['phpmailer_exception_code'] ?? null) : null;
    $observer->report('NO', false, ['source' => 'wordpress', 'code' => is_int($code) ? $code : null]);
});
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
        'invalid' => 'The requested action could not be completed.',
        'test' => 'Sandbox failure reported. Check the dashboard and the sandbox inbox.',
        'unreachable' => 'The dashboard did not acknowledge the sandbox test. Check the site connection and try again.',
    ][sanitize_key($_GET['monitor_notice'] ?? '')] ?? '';
    ?>
    <div class="wrap" style="max-width: 760px">
    <h1>Mail Monitor</h1>
    <?php if ($notice): ?><div class="notice notice-info"><p><?php echo esc_html($notice); ?></p></div><?php endif; ?>
    <?php if (!function_exists('wp_mail_smtp')): ?><div class="notice notice-warning"><p>Activate WP Mail SMTP to monitor its mail connections.</p></div><?php endif; ?>
    <section class="card" style="max-width: none" aria-labelledby="monitor-connection-heading">
    <h2 id="monitor-connection-heading">Site connection</h2>
    <?php if (ready($config)): ?>
    <p>Site ID <code><?php echo esc_html($config['site']); ?></code></p>
    <?php else: ?>
    <p>Waiting for automatic registration. If this persists, check the server provisioning settings.</p>
    <?php endif; ?>
    </section>
    <?php if (ready($config)): ?>
    <section class="card" style="max-width: none" aria-labelledby="monitor-test-heading">
    <h2 id="monitor-test-heading">Sandbox test</h2>
    <p>Send a simulated failure to the dashboard to verify reporting for this site.</p>
    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
    <?php wp_nonce_field('candid_mail_monitor'); ?>
    <input type="hidden" name="action" value="candid_mail_monitor">
    <button class="button" name="operation" value="test">Simulate mail failure</button>
    </form>
    </section>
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
    if ($operation === 'test' && ready(settings())) {
        $block = static fn() => false;
        add_filter('pre_wp_mail', $block, PHP_INT_MAX, 0);
        try {
            $sent = wp_mail('sandbox@example.test', 'Mail Monitor sandbox test', '');
        } finally {
            remove_filter('pre_wp_mail', $block, PHP_INT_MAX);
        }
        $failure = event('NO', true) + ['failure' => ['source' => 'simulation', 'code' => null]];
        $result = $sent === false && deliver($failure) ? 'test' : 'unreachable';
    }
    wp_safe_redirect(add_query_arg(['page' => 'candid-mail-monitor', 'monitor_notice' => $result], admin_url('options-general.php')));
    exit;
});
