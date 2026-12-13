<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\PHPMailer;

function json_response(int $code, array $body): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($body, JSON_UNESCAPED_SLASHES);
    exit;
}

function configured_sites(PDO $db): array
{
    $sites = json_decode(getenv('MAIL_MONITOR_SITES') ?: '{}', true);
    if (!is_array($sites) || count($sites) > 100) {
        throw new RuntimeException('Invalid site configuration.');
    }
    foreach ($sites as $id => $site) {
        if (!is_string($id) || !preg_match('/^[a-z0-9][a-z0-9_-]{0,63}$/D', $id)
            || !is_string($site['name'] ?? null) || trim($site['name']) === '' || strlen($site['name']) > 100
            || !is_string($site['key'] ?? null) || strlen($site['key']) < 32
            || (isset($site['sandbox_only']) && !is_bool($site['sandbox_only']))) {
            throw new RuntimeException('Invalid site configuration.');
        }
    }
    foreach ($db->query('SELECT id,name,signing_key FROM registered_sites') as $site) {
        $sites[$site['id']] ??= ['name' => $site['name'], 'key' => $site['signing_key']];
    }
    return $sites;
}

function database(): PDO
{
    $path = (string) getenv('MAIL_MONITOR_DB');
    $parent = realpath(dirname($path));
    $public = realpath($_SERVER['DOCUMENT_ROOT'] ?? '') ?: __DIR__;
    if (!str_starts_with($path, '/') || !$parent || $parent === $public || str_starts_with($parent, $public . '/')
        || is_link($path) || $public === DIRECTORY_SEPARATOR) {
        throw new RuntimeException('Set a private database path.');
    }
    umask(0077);
    $db = new PDO('sqlite:' . $parent . '/' . basename($path), options: [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $db->exec("PRAGMA busy_timeout=5000;
        CREATE TABLE IF NOT EXISTS events (
            site TEXT NOT NULL, id TEXT NOT NULL, sent_at INTEGER NOT NULL, result TEXT NOT NULL,
            sandbox INTEGER NOT NULL, alert TEXT NOT NULL,
            PRIMARY KEY (site, id)
        );
        CREATE TABLE IF NOT EXISTS failure_details (
            site TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL, code INTEGER,
            PRIMARY KEY (site, id)
        );
        CREATE INDEX IF NOT EXISTS by_site ON events (site,sandbox,sent_at DESC);
        CREATE INDEX IF NOT EXISTS by_time ON events (sandbox,sent_at DESC);
        CREATE TABLE IF NOT EXISTS registered_sites (
            id TEXT PRIMARY KEY, name TEXT NOT NULL, signing_key TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);");
    return $db;
}

function register_site(): never
{
    $token = (string) getenv('MAIL_MONITOR_REGISTRATION_TOKEN');
    if (strlen($token) < 32 || !hash_equals($token, (string) ($_SERVER['HTTP_X_MONITOR_REGISTRATION'] ?? ''))) {
        json_response(401, ['error' => 'unauthorized']);
    }
    $body = file_get_contents('php://input', false, null, 0, 1025);
    $request = $body !== false && strlen($body) <= 1024 ? json_decode($body, true) : null;
    $id = $request['site'] ?? null;
    $name = $request['name'] ?? null;
    $key = $request['key'] ?? null;
    if (!is_string($id) || !preg_match('/^wp-[a-f0-9]{32}$/D', $id)
        || !is_string($key) || !preg_match('/^[a-f0-9]{64}$/D', $key)
        || !is_string($name) || trim($name) === '' || strlen($name) > 100
        || preg_match('/[\x00-\x1f\x7f]/', $name)) {
        json_response(422, ['error' => 'invalid_site']);
    }
    $db = database();
    if (isset(configured_sites($db)[$id]) && !registered_site_key($db, $id)) {
        json_response(409, ['error' => 'site_conflict']);
    }
    $save = $db->prepare('INSERT INTO registered_sites (id,name,signing_key) VALUES (?,?,?) ON CONFLICT(id) DO NOTHING');
    $save->execute([$id, $name, $key]);
    if (!hash_equals(registered_site_key($db, $id), $key)) {
        json_response(409, ['error' => 'site_conflict']);
    }
    json_response(200, ['site' => $id]);
}

function registered_site_key(PDO $db, string $id): string
{
    $lookup = $db->prepare('SELECT signing_key FROM registered_sites WHERE id=?');
    $lookup->execute([$id]);
    return (string) $lookup->fetchColumn();
}

function recipients(PDO $db, bool $test): array
{
    $stmt = $db->prepare("SELECT value FROM settings WHERE name IN ('alert_recipients', ?)
        ORDER BY name = 'alert_recipients' DESC LIMIT 1");
    $stmt->execute([$test ? 'test_recipients' : 'live_recipients']);
    return json_decode((string) $stmt->fetchColumn(), true) ?? [];
}

function parse_recipients(string $text): ?array
{
    $values = array_values(array_unique(preg_split('/[\s,;]+/', trim($text), -1, PREG_SPLIT_NO_EMPTY)));
    if (count($values) > 15) {
        return null;
    }
    foreach ($values as $email) {
        if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 254) {
            return null;
        }
    }
    return $values;
}

function alert_for(PDO $db, array $event, string $name): string
{
    $emails = recipients($db, $event['test']);
    if (!$emails) {
        return 'No recipients configured';
    }

    $host = (string) getenv('MAIL_MONITOR_SMTP_HOST');
    $port = (int) getenv('MAIL_MONITOR_SMTP_PORT');
    $mode = (string) getenv('MAIL_MONITOR_SMTP_TLS');
    try {
        if ($host === '' || $port < 1 || $port > 65535 || !in_array($mode, ['starttls', 'smtps'], true)) {
            throw new RuntimeException('SMTP configuration missing.');
        }
        require_once __DIR__ . '/vendor/autoload.php';
        $mail = new PHPMailer(true);
        $mail->isSMTP();
        $mail->Host = $host;
        $mail->Port = $port;
        $mail->SMTPSecure = $mode === 'smtps' ? PHPMailer::ENCRYPTION_SMTPS : PHPMailer::ENCRYPTION_STARTTLS;
        $mail->Username = (string) getenv('MAIL_MONITOR_SMTP_USER');
        $mail->Password = (string) getenv('MAIL_MONITOR_SMTP_PASSWORD');
        $mail->SMTPAuth = true;
        $mail->Timeout = 10;
        $mail->CharSet = 'UTF-8';
        $mail->setFrom((string) getenv('MAIL_MONITOR_SMTP_FROM'), 'WordPress Mail Monitor');
        // BCC lets each admin receive the alert without publishing the recipient list.
        foreach ($emails as $email) {
            $mail->addBCC($email);
        }
        $mail->Subject = ($event['test'] ? '[Sandbox] ' : '') . 'WordPress mail failed on ' . $name;
        $mail->Body = ($event['test'] ? "Sandbox check. Normal website mail was unaffected.\n\n" : '')
            . "A send attempt on $name reported NO at " . india_time($event['time']) . ".\n"
            . "Open Mail Monitor to review this site's send history.";
        return $mail->send() ? 'Accepted by alert SMTP' : 'Alert send failed';
    } catch (Throwable) {
        return 'Alert send failed';
    }
}

function read_event(array $sites): array
{
    $body = file_get_contents('php://input', false, null, 0, 2049);
    if ($body === false || strlen($body) > 2048) {
        json_response(413, ['error' => 'payload_size']);
    }
    $event = json_decode($body, true);
    $site = $event['site'] ?? null;
    $time = (string) ($_SERVER['HTTP_X_MONITOR_TIME'] ?? '');
    $sig = (string) ($_SERVER['HTTP_X_MONITOR_SIGNATURE'] ?? '');
    if (!is_string($site) || !isset($sites[$site]) || !preg_match('/^\d{10}$/D', $time)
        || abs(time() - (int) $time) > 300
        || !hash_equals(hash_hmac('sha256', $time . "\n" . $body, $sites[$site]['key']), $sig)) {
        json_response(401, ['error' => 'unauthorized']);
    }
    $now = (int) floor(microtime(true) * 1000);
    $failure = $event['failure'] ?? null;
    $failurePresent = array_key_exists('failure', $event);
    $validFailure = is_array($failure) && count($failure) === 2
        && in_array($failure['source'] ?? null, ['wordpress', 'wp-mail-smtp', 'php-mailer', 'simulation'], true)
        && array_key_exists('code', $failure) && ($failure['code'] === null || is_int($failure['code']))
        && (($failure['source'] === 'simulation') === ($event['test'] ?? null));
    if (count($event) !== ($failurePresent ? 6 : 5)
        || ($failurePresent && (($event['result'] ?? null) !== 'NO' || !$validFailure)) || !is_string($event['id'] ?? null)
        || !preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/D', $event['id'])
        || !in_array($event['result'] ?? null, ['YES', 'NO'], true)
        || !is_bool($event['test'] ?? null) || !is_int($event['time'] ?? null)
        || $event['time'] < $now - 86_400_000 || $event['time'] > $now + 300_000
        || (!empty($sites[$site]['sandbox_only']) && !$event['test'])) {
        json_response(422, ['error' => 'invalid_event']);
    }
    return $event;
}

function ingest(PDO $db, array $event, string $name): never
{
    $db->exec('BEGIN IMMEDIATE');
    try {
        $lookup = $db->prepare('SELECT result,sent_at,sandbox,alert FROM events WHERE site=? AND id=?');
        $lookup->execute([$event['site'], $event['id']]);
        $existing = $lookup->fetch(PDO::FETCH_ASSOC);
        $lookup->closeCursor();
        if ($existing) {
            $details = $db->prepare('SELECT source,code FROM failure_details WHERE site=? AND id=?');
            $details->execute([$event['site'], $event['id']]);
            $storedFailure = $details->fetch(PDO::FETCH_ASSOC) ?: null;
            $details->closeCursor();
            $incomingFailure = isset($event['failure'])
                ? ['source' => $event['failure']['source'], 'code' => $event['failure']['code']] : null;
            $db->exec('COMMIT');
            if ($existing['result'] !== $event['result'] || (int) $existing['sent_at'] !== $event['time']
                || (bool) $existing['sandbox'] !== $event['test'] || $storedFailure !== $incomingFailure) {
                json_response(409, ['error' => 'event_conflict']);
            }
            json_response(200, ['id' => $event['id'], 'alert' => $existing['alert']]);
        }
        $last = $db->prepare('SELECT result,sent_at FROM events WHERE site=? AND sandbox=0 ORDER BY sent_at DESC,rowid DESC LIMIT 1');
        $last->execute([$event['site']]);
        $previous = $last->fetch(PDO::FETCH_ASSOC);
        $last->closeCursor();
        $notify = $event['result'] === 'NO' && ($event['test'] || !$previous
            || ((int) $previous['sent_at'] <= $event['time'] && $previous['result'] === 'YES'));
        $alert = $notify ? 'Sending alert' : ($event['result'] === 'NO' ? 'No new alert' : '—');
        $write = $db->prepare('INSERT INTO events (site,id,sent_at,result,sandbox,alert) VALUES (?,?,?,?,?,?)');
        $write->execute([$event['site'], $event['id'], $event['time'], $event['result'], (int) $event['test'], $alert]);
        if (isset($event['failure'])) {
            $details = $db->prepare('INSERT INTO failure_details (site,id,source,code) VALUES (?,?,?,?)');
            $details->execute([$event['site'], $event['id'], $event['failure']['source'], $event['failure']['code']]);
        }
        $cleanup = $db->prepare('DELETE FROM events WHERE sent_at < ?');
        $cleanup->execute([(time() - 30 * 86400) * 1000]);
        $db->exec('DELETE FROM failure_details WHERE NOT EXISTS (
            SELECT 1 FROM events WHERE events.site=failure_details.site AND events.id=failure_details.id
        )');
        $db->exec('COMMIT');
    } catch (Throwable $e) {
        $db->exec('ROLLBACK');
        throw $e;
    }
    if ($notify) {
        $alert = alert_for($db, $event, $name);
        $db->prepare('UPDATE events SET alert=? WHERE site=? AND id=?')->execute([$alert, $event['site'], $event['id']]);
    }
    json_response(201, ['id' => $event['id'], 'alert' => $alert]);
}

function india_time(int $millis): string
{
    return (new DateTimeImmutable('@' . intdiv($millis, 1000)))->setTimezone(new DateTimeZone('Asia/Kolkata'))
        ->format('j M Y, g:i:s A') . ' IST';
}

function e(string $str): string
{
    return htmlspecialchars($str, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$isLocal = getenv('MAIL_MONITOR_LOCAL_TEST') === '1';
$method = $_SERVER['REQUEST_METHOD'] ?? '';
$isEvent = isset($_GET['event']);
$isRegistration = isset($_GET['register']);
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Content-Security-Policy: default-src \'none\'; style-src \'unsafe-inline\'; form-action \'self\'; frame-ancestors \'none\'; base-uri \'none\'');
try {
    if ($isEvent || $isRegistration) {
        if ($method !== 'POST') {
            header('Allow: POST');
            json_response(405, ['error' => 'method']);
        }
        if ($isRegistration) {
            register_site();
        }
        $db = database();
        $sites = configured_sites($db);
        $event = read_event($sites);
        ignore_user_abort(true);
        ingest($db, $event, str_replace(["\r", "\n"], ' ', $sites[$event['site']]['name']));
    }
    $password = (string) getenv('MAIL_MONITOR_PASSWORD');
    if (strlen($password) < 16) {
        throw new RuntimeException('Dashboard password is missing.');
    }
    session_name('candid_mail_monitor');
    session_set_cookie_params(['httponly' => true, 'secure' => !$isLocal, 'samesite' => 'Strict']);
    ini_set('session.use_strict_mode', '1');
    session_start();
    $_SESSION['csrf'] ??= bin2hex(random_bytes(32));
    $loggedIn = isset($_SESSION['auth']) && $_SESSION['auth'] === hash('sha256', $password)
        && (int) ($_SESSION['until'] ?? 0) > time();
    $message = '';
    if ($method === 'POST') {
        if (!hash_equals($_SESSION['csrf'], (string) ($_POST['csrf'] ?? ''))) {
            http_response_code(403);
            exit('Please reload the page and try again.');
        }
        $action = $_POST['action'] ?? '';
        if ($action === 'login') {
            if (hash_equals($password, (string) ($_POST['password'] ?? ''))) {
                session_regenerate_id(true);
                $_SESSION = ['auth' => hash('sha256', $password), 'until' => time() + 8 * 3600, 'csrf' => bin2hex(random_bytes(32))];
                header('Location: ?view=live', true, 303);
                exit;
            }
            usleep(400_000);
            $message = 'That password didn’t match.';
        } elseif ($loggedIn && $action === 'logout') {
            $_SESSION = [];
            session_destroy();
            header('Location: ?view=live', true, 303);
            exit;
        } elseif ($loggedIn && $action === 'recipients') {
            $input = $_POST['alert_recipients'] ?? null;
            $addresses = is_string($input) ? parse_recipients($input) : null;
            if ($addresses === null) {
                $message = 'Enter up to 15 valid email addresses.';
            } else {
                $db = database();
                $write = $db->prepare('INSERT INTO settings (name,value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value');
                $write->execute(['alert_recipients', json_encode($addresses)]);
                $message = 'Alert recipients saved.';
            }
        }
    }
    $csrf = $_SESSION['csrf'];
    session_write_close();

    if ($loggedIn) {
        $db ??= database();
        $sites = configured_sites($db);
        $site = is_string($_GET['site'] ?? null) && isset($sites[$_GET['site']]) ? $_GET['site'] : '';
        $sandbox = ($_GET['view'] ?? '') === 'sandbox';
        $since = (time() - 30 * 86400) * 1000;
        $view = $sandbox ? 'sandbox' : 'live';
        $historyFilter = ' FROM events WHERE sandbox=? AND sent_at>=?' . ($site !== '' ? ' AND site=?' : '');
        $historyParams = $site !== '' ? [(int) $sandbox, $since, $site] : [(int) $sandbox, $since];
        $count = $db->prepare("SELECT COUNT(*) AS total, COUNT(CASE WHEN result='NO' THEN 1 END) AS failures" . $historyFilter);
        $count->execute($historyParams);
        $totals = $count->fetch(PDO::FETCH_ASSOC);
        $totalResults = (int) $totals['total'];
        $failedResults = (int) $totals['failures'];
        $pageSize = 25;
        $lastPage = max(1, (int) ceil($totalResults / $pageSize));
        $requestedPage = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $page = min($lastPage, $requestedPage ?: 1);
        $offset = ($page - 1) * $pageSize;
        $hist = $db->prepare('SELECT site,sent_at,result,alert,'
            . '(SELECT source FROM failure_details WHERE failure_details.site=events.site AND failure_details.id=events.id) AS failure_source,'
            . '(SELECT code FROM failure_details WHERE failure_details.site=events.site AND failure_details.id=events.id) AS failure_code'
            . $historyFilter . ' ORDER BY sent_at DESC,rowid DESC LIMIT ' . $pageSize . ' OFFSET ' . $offset);
        $hist->execute($historyParams);
        $history = $hist->fetchAll(PDO::FETCH_ASSOC);
        $recent = $db->prepare('SELECT sent_at,result FROM events WHERE site=? AND sandbox=? AND sent_at>=? ORDER BY sent_at DESC,rowid DESC LIMIT 1');
    }
} catch (Throwable) {
    if ($isEvent || $isRegistration) {
        json_response(503, ['error' => 'service_unavailable']);
    }
    http_response_code(503);
    exit('Mail Monitor is unavailable. Check its server configuration.');
}
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mail Monitor</title>
<style>
:root{color-scheme:light;--ink:#17243a;--muted:#506078;--line:#dfe6ef;--paper:#fff;--bg:#f1f4f8;--blue:#174fac;--nav:#142641;--good:#12624b;--bad:#992d33}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font: .9375rem/1.5 system-ui,sans-serif;min-height:100vh}
h1,h2,h3,p{margin:0}
h1,h2,h3{line-height:1.15;letter-spacing:-.035em}
h1{font-size:clamp(2rem,5vw,3rem)}
h2{font-size:1.25rem}
a{color:var(--blue)}
button,.control{display:inline-flex;align-items:center;justify-content:center;min-height:2.5rem;padding:.4rem .75rem;border:1px solid #bac8db;border-radius:.5rem;color:var(--blue);background:#fff;font:inherit;font-weight:650;text-decoration:none;cursor:pointer}
button:hover,.control:hover{background:#edf4ff}
.primary{background:var(--blue);color:#fff;border-color:var(--blue)}
.primary:hover{background:#143f85}
:focus-visible{outline:3px solid #3e8bd8;outline-offset:2px}
label{display:block;margin-bottom:.3rem;font-size:.82rem;font-weight:670}
input,select,textarea{min-height:2.5rem;padding:.45rem .65rem;border:1px solid #bac8db;border-radius:.5rem;color:inherit;background:#fff;font:inherit}
input,textarea{width:100%}
textarea{min-height:5.75rem;resize:vertical}
.muted{color:var(--muted)}
.shell{display:grid;grid-template-columns:clamp(11rem,19vw,15rem) minmax(0,1fr);min-height:100vh}
.rail{background:var(--nav);color:#fff;padding:2rem clamp(.85rem,3vw,1.65rem);display:flex;flex-direction:column;gap:2rem}
.brand{display:flex;gap:.65rem;align-items:center;font-weight:740;line-height:1.15}
.brand-mark{width:2.1rem;aspect-ratio:1;display:grid;place-items:center;border-radius:.45rem;background:#d6e9ff;color:#163d72;font-size:1.2rem}
.rail nav{display:grid;gap:.45rem}
.rail nav a,.rail .logout{padding:.55rem .7rem;border-radius:.45rem;color:#e0eaff;text-decoration:none;border:1px solid transparent}
.rail nav a:hover,.rail .logout:hover{background:#223a5c}
.rail nav a[aria-current=page]{background:#e7efff;color:#153e7c;font-weight:680}
.rail .logout{background:transparent}
.rail form{margin-top:auto}
.workspace{width:100%;max-width:88rem;padding:clamp(1rem,4vw,3.1rem);display:grid;gap:1.15rem;align-content:start;min-width:0}
.page-title p{margin-top:.45rem}
.metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));background:var(--paper);border:1px solid var(--line);border-radius:.8rem}
.metric{padding:clamp(.6rem,2.6vw,1.2rem)}
.metric + .metric{border-left:1px solid var(--line)}
.metric b{display:block;font-size:clamp(1.4rem,3.5vw,2rem);letter-spacing:-.04em;line-height:1.1;font-variant-numeric:tabular-nums}
.metric span{color:var(--muted);font-size:.8rem}
.panel{background:var(--paper);border:1px solid var(--line);border-radius:.8rem;min-width:0}
.panel-head{padding:1rem 1.2rem;display:flex;flex-wrap:wrap;gap:.7rem;justify-content:space-between;align-items:end}
.panel-head p{margin-top:.25rem;font-size:.85rem}
.filter{display:flex;gap:.5rem;align-items:end;flex-wrap:wrap}
.filter select{max-width:13rem;width:100%;min-width:8rem}
.scroll{overflow:auto;max-height:clamp(18rem,48vh,34rem)}
table{width:100%;min-width:44rem;border-collapse:collapse;text-align:left;font-size:.875rem}
th,td{padding:.68rem .8rem;border-bottom:1px solid var(--line);vertical-align:top}
th:first-child,td:first-child{padding-left:1.2rem}
thead th{position:sticky;top:0;background:#f2f6fc;color:#435570;font-size:.78rem;z-index:1}
tbody tr:hover{background:#f6f9ff}
time{white-space:nowrap;font-variant-numeric:tabular-nums}
.badge{display:inline-flex;gap:.32rem;align-items:center;white-space:nowrap;border-radius:20rem;padding:.14rem .48rem;background:#eff2f6;color:#465873;font-size:.76rem;font-weight:670}
.badge::before{content:"";width:.36rem;height:.36rem;border-radius:50%;background:currentColor}
.good{background:#e8f6ef;color:var(--good)}
.bad{background:#fbecee;color:var(--bad)}
.empty,.notice{padding:.8rem 1.2rem}
.notice{background:#eaf2ff;border-radius:.5rem;color:#1d416f}
.secondary-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:1.15rem}
.site-list{list-style:none;padding:0;margin:0}
.site-list li{display:flex;justify-content:space-between;align-items:center;gap:.5rem;padding:.7rem 1.2rem;border-top:1px solid var(--line);overflow-wrap:anywhere}
.site-list small{display:block}
.alert-form{padding:0 1.2rem 1rem}
.alert-form button{margin-top:.6rem}
.alert-form .notice{margin-bottom:.7rem}
.pagination{padding:.75rem 1.2rem;display:flex;gap:.45rem;align-items:center;flex-wrap:wrap}
.pagination p{margin-right:auto}
.pagination .control{min-height:2.2rem}
.login-wrap{min-height:100vh;display:grid;place-items:center;padding:1rem;background:linear-gradient(148deg,#142641 0 50%,var(--bg) 50% 100%)}
.login{width:min(100%,28rem);padding:clamp(1.2rem,4vw,2.1rem);box-shadow:0 15px 52px #10264226}
.login h1{margin:.85rem 0 .35rem;font-size:2rem}
.login form{margin-top:1.2rem}
.login input{margin-bottom:.8rem}
.login .notice{margin-top:.7rem}
@media(max-width:56rem){.shell{display:block}.rail{padding:.75rem 1rem;gap:.65rem;flex-direction:row;flex-wrap:wrap;align-items:center}.rail nav{display:flex;order:3;width:100%;flex-wrap:wrap}.rail form{margin:0 0 0 auto}}
@media(max-width:40rem){
    .secondary-grid{grid-template-columns:1fr}
    .metrics .metric span{display:block}
    .panel-head{align-items:start}
    .site-list li{flex-wrap:wrap}
    .scroll{max-height:31rem}
    table,tbody{display:block;min-width:0}
    thead{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
    tbody tr{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:.28rem .65rem;padding:.75rem 1.2rem;border-top:1px solid var(--line)}
    tbody td,tbody td:first-child{padding:0;border:0;overflow-wrap:anywhere}
    .event-time{grid-column:1 / -1;font-size:.78rem;color:var(--muted)}
    .event-note{grid-column:1 / -1}
}
</style>
</head>
<body>
<?php if (!$loggedIn): ?>
<main class="login-wrap">
<section class="login panel" aria-labelledby="login-title">
    <span class="brand-mark" aria-hidden="true">✉</span>
    <h1 id="login-title">Mail Monitor</h1>
    <p class="muted">Sign in to review mail delivery and manage alerts.</p>
    <?php if ($message !== ''): ?><p class="notice" role="alert"><?= e($message) ?></p><?php endif; ?>
    <form method="post">
        <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
        <label for="password">Dashboard password</label>
        <input type="password" required name="password" id="password" autocomplete="current-password">
        <button class="primary" name="action" value="login">Sign in</button>
    </form>
</section>
</main>
<?php else: ?>
<div class="shell">
<aside class="rail">
    <div class="brand"><span class="brand-mark" aria-hidden="true">✉</span>Mail Monitor</div>
    <nav aria-label="Mail Monitor">
        <a href="?view=live"<?= !$sandbox ? ' aria-current="page"' : '' ?>>Live mail</a>
        <a href="?view=sandbox"<?= $sandbox ? ' aria-current="page"' : '' ?>>Sandbox tests</a>
        <a href="#alerts">Alert recipients</a>
    </nav>
    <form method="post"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><button class="logout" name="action" value="logout">Sign out</button></form>
</aside>
<main class="workspace">
    <header class="page-title">
        <h1><?= $sandbox ? 'Sandbox tests' : 'Live mail' ?></h1>
        <p class="muted"><?= $sandbox ? 'Review simulated failures and their alert status.' : 'Review mail results across your connected sites.' ?></p>
    </header>
    <?php if ($message !== ''): ?><p class="notice" role="status"><?= e($message) ?></p><?php endif; ?>
    <div class="metrics" aria-label="Send history totals for the last 30 days">
        <div class="metric"><b><?= $totalResults ?></b><span>Reports</span></div>
        <div class="metric"><b><?= $totalResults - $failedResults ?></b><span>Succeeded</span></div>
        <div class="metric"><b><?= $failedResults ?></b><span>Failed</span></div>
    </div>
    <section class="panel" aria-labelledby="history-title">
        <div class="panel-head">
            <div><h2 id="history-title">Send history</h2><p class="muted">Last 30 days</p></div>
            <form method="get" class="filter">
                <input type="hidden" name="view" value="<?= e($view) ?>">
                <div><label for="site">Site</label><select name="site" id="site"><option value="">All sites</option>
                <?php foreach ($sites as $id => $record): ?><option value="<?= e($id) ?>"<?= $site === $id ? ' selected' : '' ?>><?= e($record['name']) ?></option><?php endforeach; ?>
                </select></div><button>Filter</button>
            </form>
        </div>
        <?php if (!$history): ?>
            <p class="empty muted">No reports for this view yet.</p>
        <?php else: ?>
        <?php $failureLabels = ['wordpress' => 'WordPress mail error', 'wp-mail-smtp' => 'WP Mail SMTP error', 'php-mailer' => 'PHP mailer error', 'simulation' => 'Simulated failure']; ?>
        <div class="scroll" tabindex="0" aria-label="Scrollable send history">
        <table role="table" aria-labelledby="history-title">
            <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Time (IST)</th><th role="columnheader" scope="col">Site</th><th role="columnheader" scope="col">Result</th><th role="columnheader" scope="col">Failure details</th><th role="columnheader" scope="col">Alert</th></tr></thead>
            <tbody role="rowgroup">
            <?php foreach ($history as $row):
                $failed = $row['result'] === 'NO';
                $failureLabel = $failureLabels[$row['failure_source'] ?? ''] ?? ($failed ? 'Details unavailable' : '—');
            ?>
            <tr role="row">
                <td role="cell" class="event-time"><time datetime="<?= e(gmdate(DATE_ATOM, intdiv((int) $row['sent_at'], 1000))) ?>"><?= e(india_time((int) $row['sent_at'])) ?></time></td>
                <td role="cell"><?= e($sites[$row['site']]['name'] ?? $row['site']) ?></td>
                <td role="cell"><span class="badge <?= $failed ? 'bad' : 'good' ?>"><?= $failed ? 'Failed' : 'Succeeded' ?></span></td>
                <td role="cell" class="event-note"><?= e($failureLabel . ($row['failure_code'] !== null ? ' · code ' . $row['failure_code'] : '')) ?></td>
                <td role="cell" class="muted event-note"><?= e($row['alert']) ?></td>
            </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        </div>
        <nav class="pagination" aria-label="Send history pagination">
            <p class="muted"><?= $offset + 1 ?>–<?= $offset + count($history) ?> of <?= $totalResults ?></p>
            <?php if ($page > 1): ?><a class="control" rel="prev" href="?<?= e(http_build_query(['view' => $view, 'site' => $site, 'page' => $page - 1])) ?>">Previous</a><?php endif; ?>
            <?php if ($page < $lastPage): ?><a class="control" rel="next" href="?<?= e(http_build_query(['view' => $view, 'site' => $site, 'page' => $page + 1])) ?>">Next</a><?php endif; ?>
        </nav>
        <?php endif; ?>
    </section>
    <div class="secondary-grid">
        <section class="panel" aria-labelledby="sites-title">
            <div class="panel-head"><h2 id="sites-title">Connected sites</h2></div>
            <?php if (!$sites): ?><p class="empty muted">No sites connected.</p><?php endif; ?>
            <ul class="site-list">
            <?php foreach ($sites as $id => $record):
                $recent->execute([$id, (int) $sandbox, $since]);
                $state = $recent->fetch(PDO::FETCH_ASSOC);
                $recent->closeCursor();
                $stateClass = $state ? ($state['result'] === 'YES' ? 'good' : 'bad') : '';
            ?>
            <li><div><strong><?= e($record['name']) ?></strong><?php if ($state): ?><small class="muted"><?= e(india_time((int) $state['sent_at'])) ?></small><?php endif; ?></div>
                <span class="badge <?= $stateClass ?>"><?= $state ? ($state['result'] === 'YES' ? 'Last send succeeded' : 'Last send failed') : 'No reports' ?></span>
            </li>
            <?php endforeach; ?>
            </ul>
        </section>
        <section class="panel" id="alerts" aria-labelledby="alerts-title">
            <div class="panel-head"><div><h2 id="alerts-title">Alert recipients</h2><p class="muted">One list for live and sandbox alerts.</p></div></div>
            <?php $liveRecipients = recipients($db, false); $sandboxRecipients = recipients($db, true); ?>
            <form method="post" class="alert-form">
                <?php if ($liveRecipients !== $sandboxRecipients): ?>
                <p class="notice">Review the existing addresses before saving the shared list.</p>
                <?php endif; ?>
                <input type="hidden" name="csrf" value="<?= e($csrf) ?>">
                <label for="alert_recipients">Email addresses, one per line</label>
                <textarea name="alert_recipients" id="alert_recipients" placeholder="team@example.com"><?= e(implode("\n", $liveRecipients ?: $sandboxRecipients)) ?></textarea>
                <button class="primary" name="action" value="recipients">Save recipients</button>
            </form>
        </section>
    </div>
</main>
</div>
<?php endif; ?>
</body>
</html>
