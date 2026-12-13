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
    $connected = ready($config);
    $noticeKey = sanitize_key($_GET['monitor_notice'] ?? '');
    $notice = [
        'invalid' => 'The requested action could not be completed.',
        'test' => 'Sandbox failure reported. Check Sandbox tests in Mail Monitor.',
        'unreachable' => 'The monitor did not acknowledge the sandbox test. Check the connection and try again.',
    ][$noticeKey] ?? '';
    ?>
    <style>
        .cmm-screen{max-width:68rem;color:#17243a}
        .cmm-screen h1{padding:0;margin:0;font-size:clamp(1.9rem,4vw,2.65rem);line-height:1.1;letter-spacing:-.05em;font-weight:720}
        .cmm-screen h2,.cmm-screen p{margin:0}
        .cmm-screen h2{font-size:1.15rem;line-height:1.25}
        .cmm-screen p{font-size:.9rem}
        .cmm-screen .cmm-heading{padding:1.35rem 0 1.1rem}
        .cmm-screen .cmm-heading p{margin-top:.45rem;color:#506078}
        .cmm-screen .cmm-connection{padding:clamp(1rem,3vw,1.6rem);border-radius:.8rem;background:#142641;color:#fff}
        .cmm-screen .cmm-connection h2{color:inherit}
        .cmm-screen .cmm-connection p{color:#d7e4f6;margin-top:.45rem}
        .cmm-screen .cmm-connection-head{display:flex;justify-content:space-between;align-items:center;gap:.6rem;flex-wrap:wrap}
        .cmm-screen .cmm-status{background:#d9f4e7;color:#14553f;padding:.2rem .55rem;border-radius:10rem;font-size:.75rem;font-weight:700}
        .cmm-screen .cmm-pending{background:#fff0cc;color:#604300}
        .cmm-screen .cmm-site-id{display:flex;gap:.55rem 1rem;align-items:center;flex-wrap:wrap;margin:1rem 0 0;padding-top:.85rem;border-top:1px solid #ffffff37}
        .cmm-screen .cmm-site-id dt{color:#d7e4f6;font-size:.85rem}
        .cmm-screen .cmm-site-id dd{margin:0;min-width:0;overflow-wrap:anywhere}
        .cmm-screen .cmm-site-id code{color:#fff;background:#ffffff14;border-radius:.3rem;padding:.2rem .4rem;user-select:all}
        .cmm-screen .cmm-test{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.8rem;padding:clamp(1rem,3vw,1.6rem);margin-top:.85rem;background:#fff;border:1px solid #d6dfeb;border-radius:.8rem}
        .cmm-screen .cmm-test p{margin-top:.35rem;color:#506078;max-width:35rem}
        .cmm-screen .cmm-test .button{min-height:2.6rem;padding-inline:.85rem}
        .cmm-screen .cmm-feedback{margin:0 0 .85rem;padding:.6rem .85rem;border:1px solid #eed69e;border-radius:.45rem;background:#fff7e6;color:#654400}
        .cmm-screen .cmm-success{border-color:#acdcca;background:#e8f6ee;color:#14553f}
        .cmm-screen .cmm-error{border-color:#e7b5b9;background:#fbeced;color:#8d242c}
    </style>
    <div class="wrap cmm-screen">
        <header class="cmm-heading">
            <h1>Mail Monitor</h1>
            <p>Report this site’s mail activity and verify failure reporting.</p>
        </header>
        <?php if ($notice): ?>
            <div class="cmm-feedback <?= $noticeKey === 'test' ? 'cmm-success' : 'cmm-error' ?>" role="status">
                <p><?= esc_html($notice) ?></p>
            </div>
        <?php endif; ?>
        <?php if (!function_exists('wp_mail_smtp')): ?>
            <div class="cmm-feedback">
                <p>Activate WP Mail SMTP to monitor its mail connections.</p>
            </div>
        <?php endif; ?>
        <section class="cmm-connection" aria-labelledby="monitor-connection-heading">
            <div class="cmm-connection-head">
                <h2 id="monitor-connection-heading">Site connection</h2>
                <span class="cmm-status<?= $connected ? '' : ' cmm-pending' ?>"><?= $connected ? 'Configured' : 'Awaiting registration' ?></span>
            </div>
            <?php if ($connected): ?>
                <dl class="cmm-site-id"><dt>Site ID</dt><dd><code><?= esc_html($config['site']) ?></code></dd></dl>
            <?php else: ?>
                <p>Registration starts automatically when the server connection is configured.</p>
            <?php endif; ?>
        </section>
        <?php if ($connected): ?>
            <section class="cmm-test" aria-labelledby="monitor-test-heading">
                <div>
                    <h2 id="monitor-test-heading">Sandbox test</h2>
                    <p>Report a simulated failure to Mail Monitor. This skips delivery of the test message.</p>
                </div>
                <form method="post" action="<?= esc_url(admin_url('admin-post.php')) ?>">
                    <?php wp_nonce_field('candid_mail_monitor'); ?>
                    <input type="hidden" name="action" value="candid_mail_monitor">
                    <button class="button button-primary" name="operation" value="test">Simulate mail failure</button>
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
