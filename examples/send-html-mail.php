<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

try {
    $simulate = $argc === 2 && $argv[1] === '--simulate-failure';
    if ($argc > 1 && !$simulate) {
        throw new RuntimeException('Usage: php examples/send-html-mail.php [--simulate-failure]');
    }

    $endpoint = (string) getenv('CANDID_MONITOR_URL');
    $site = (string) getenv('CANDID_MONITOR_SITE');
    $key = (string) getenv('CANDID_MONITOR_KEY');
    $url = parse_url($endpoint);
    $loopback = getenv('CANDID_MONITOR_LOCAL_TEST') === '1'
        && ($url['scheme'] ?? '') === 'http' && ($url['host'] ?? '') === '127.0.0.1';
    if (!$url || (!$loopback && ($url['scheme'] ?? '') !== 'https') || empty($url['host'])
        || isset($url['user']) || isset($url['pass']) || isset($url['fragment']) || isset($url['query'])
        || !preg_match('/^[a-z0-9][a-z0-9_-]{0,63}$/D', $site) || strlen($key) < 32) {
        throw new RuntimeException('Configure the dashboard URL, site ID and signing key before running the sample.');
    }

    if (!$simulate) {
        $recipient = (string) getenv('DEMO_MAIL_TO');
        $from = (string) getenv('DEMO_MAIL_FROM');
        if (!filter_var($recipient, FILTER_VALIDATE_EMAIL) || !filter_var($from, FILTER_VALIDATE_EMAIL)) {
            throw new RuntimeException('Set valid DEMO_MAIL_TO and DEMO_MAIL_FROM addresses.');
        }
        $sent = mail($recipient, 'Candid HTML mail example', '<p>This is a test HTML email from Candid Mail Monitor.</p>', [
            'From' => $from, 'MIME-Version' => '1.0', 'Content-Type' => 'text/html; charset=UTF-8',
        ]);
        if ($sent) {
            echo "Mail accepted by the local mailer.\n";
            exit;
        }
    }

    $hex = bin2hex(random_bytes(16));
    $id = substr($hex, 0, 8) . '-' . substr($hex, 8, 4) . '-' . substr($hex, 12, 4)
        . '-' . substr($hex, 16, 4) . '-' . substr($hex, 20);
    $event = [
        'id' => $id, 'site' => $site, 'time' => (int) floor(microtime(true) * 1000),
        'result' => 'NO', 'test' => $simulate,
        'failure' => ['source' => $simulate ? 'simulation' : 'php-mailer', 'code' => null],
    ];
    $body = json_encode($event, JSON_THROW_ON_ERROR);
    $time = (string) time();
    $signature = hash_hmac('sha256', $time . "\n" . $body, $key);

    $request = curl_init($endpoint . '?event=1');
    curl_setopt_array($request, [
        CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 5, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'X-Monitor-Time: ' . $time, 'X-Monitor-Signature: ' . $signature],
    ]);
    $reply = curl_exec($request);
    $status = curl_getinfo($request, CURLINFO_RESPONSE_CODE);
    $result = is_string($reply) ? json_decode($reply, true) : null;
    if ($status < 200 || $status >= 300 || ($result['id'] ?? null) !== $id) {
        throw new RuntimeException('The dashboard did not acknowledge the failure.');
    }
    echo ($simulate ? 'Simulated failure' : 'Mail failure') . " reported: {$id}\n";
    exit($simulate ? 0 : 1);
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
