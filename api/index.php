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
        $count = $db->prepare('SELECT COUNT(*)' . $historyFilter);
        $count->execute($historyParams);
        $totalResults = (int) $count->fetchColumn();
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
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WordPress Mail Monitor</title>
<style>
:root{color-scheme:light;--ink:#172630;--muted:#4d6471;--line:#d7e1e6;--bg:#f4f8fa;--action:#005b48;--bad:#a32229}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:1rem/1.5 system-ui,sans-serif}main{max-width:1080px;margin:auto;padding:30px 18px 52px}
h1{font-size:clamp(1.8rem,5vw,2.5rem);line-height:1.1;letter-spacing:-.045em;margin:5px 0 10px}
h2{font-size:1.22rem;margin:0 0 8px}p{margin:0 0 12px}.muted{color:var(--muted)}.top,.bar{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}
a{color:var(--action)}button,.link{font:inherit;background:#fff;border:1px solid #9bb1b4;border-radius:6px;padding:7px 12px;color:var(--action);cursor:pointer;text-decoration:none}
.primary,[aria-current=page]{background:var(--action);border-color:var(--action);color:#fff}label{display:block;font-weight:650}input,select,textarea{font:inherit;width:100%;padding:7px;border:1px solid #a4b5bf;border-radius:5px;background:white;color:var(--ink)}
textarea{min-height:100px}section,.card{background:white;border:1px solid var(--line);border-radius:10px;padding:16px;margin-top:15px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:9px;margin-bottom:16px}.card{margin-top:0}.card p{margin:0}.badge{font-weight:700;color:var(--action)}.bad{color:var(--bad)}
nav{display:flex;gap:8px;margin:16px 0}.notice{padding:8px 12px;background:#e3f0ec;border-radius:6px;margin:10px 0}.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;min-width:560px}th,td{padding:9px;border-bottom:1px solid var(--line)}th{font-size:.9rem;color:var(--muted)}.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:10px 0}.login{max-width:440px;margin:36px auto}.login input{margin:5px 0 12px}.filter{display:flex;align-items:end;gap:6px}.filter select{min-width:150px}
.top{align-items:center;padding:10px 0 18px;border-bottom:1px solid var(--line)}
.top p{margin-bottom:0}
section,.card{border-radius:14px;padding:clamp(15px,3vw,24px)}
.notice{border:1px solid #b7d6ca}
.card h2{overflow-wrap:anywhere}
th{background:var(--bg)}
tbody tr:hover{background:#f8fcfb}
.pagination{align-items:center;justify-content:flex-end;flex-wrap:wrap;margin-bottom:0}
.pagination p{margin:0}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid var(--action);outline-offset:2px}
</style></head>
<body><main>
<?php if (!$loggedIn): ?>
<section class="login"><h1>WordPress Mail Monitor</h1><p class="muted">Sign in to view site status and manage alerts.</p>
<?php if ($message !== ''): ?><p role="alert"><?php echo e($message); ?></p><?php endif; ?>
<form method="post"><input type="hidden" name="csrf" value="<?php echo e($csrf); ?>"><label for="password">Dashboard password</label><input type="password" required name="password" id="password" autocomplete="current-password"><button class="primary" name="action" value="login">Sign in</button></form>
</section>
<?php else: ?>
<header class="top"><div><h1>WordPress Mail Monitor</h1><p class="muted">See which sites reported a successful or failed send.</p></div>
<form method="post"><input type="hidden" name="csrf" value="<?php echo e($csrf); ?>"><button name="action" value="logout">Sign out</button></form></header>
<nav aria-label="Send history mode"><a class="link" href="?view=live"<?php echo !$sandbox ? ' aria-current="page"' : ''; ?>>Live mail</a><a class="link" href="?view=sandbox"<?php echo $sandbox ? ' aria-current="page"' : ''; ?>>Sandbox tests</a></nav>
<?php if ($message !== ''): ?><p class="notice" role="status"><?php echo e($message); ?></p><?php endif; ?>
<div class="cards">
<?php foreach ($sites as $id => $record):
    $recent->execute([$id, (int) $sandbox, $since]);
    $state = $recent->fetch(PDO::FETCH_ASSOC);
    $recent->closeCursor();
    $lastLabel = $state ? ($state['result'] === 'YES' ? 'Last send succeeded' : 'Last send failed') : 'No results yet';
?>
<div class="card"><h2><?php echo e($record['name']); ?></h2><p class="badge <?php echo ($state['result'] ?? '') === 'NO' ? 'bad' : ''; ?>"><?php echo e($lastLabel); ?></p>
<p class="muted"><?php echo $state ? e(india_time((int) $state['sent_at'])) : 'Waiting for this site to report.'; ?></p></div>
<?php endforeach; ?>
</div>
<section><div class="bar"><div><h2>Send history</h2><p class="muted">Last 30 days</p></div>
<form method="get" class="filter"><input type="hidden" name="view" value="<?php echo $sandbox ? 'sandbox' : 'live'; ?>"><div><label for="site">Site</label><select name="site" id="site"><option value="">All sites</option>
<?php foreach ($sites as $id => $record): ?><option value="<?php echo e($id); ?>"<?php echo $site === $id ? ' selected' : ''; ?>><?php echo e($record['name']); ?></option><?php endforeach; ?></select></div><button>Filter</button></form></div>
<?php if (!$history): ?><p>No reports for this view yet.</p>
<?php else: ?><div class="scroll"><table><thead><tr><th scope="col">Time</th><th scope="col">Site</th><th scope="col">Send result</th><th scope="col">Failure details</th><th scope="col">Alert</th></tr></thead><tbody>
<?php foreach ($history as $row): ?><tr><td><?php echo e(india_time((int) $row['sent_at'])); ?></td><td><?php echo e($sites[$row['site']]['name'] ?? $row['site']); ?></td>
<td class="badge <?php echo $row['result'] === 'NO' ? 'bad' : ''; ?>"><?php echo $row['result'] === 'YES' ? 'YES · Success' : 'NO · Failed'; ?></td><td><?php
$failureLabels = ['wordpress' => 'WordPress mail error', 'wp-mail-smtp' => 'WP Mail SMTP error',
    'php-mailer' => 'PHP mailer error', 'simulation' => 'Simulated failure'];
$label = $failureLabels[$row['failure_source']] ?? ($row['result'] === 'NO' ? 'Details unavailable' : '—');
echo e($label . ($row['failure_code'] !== null ? ' · code ' . $row['failure_code'] : ''));
?></td><td><?php echo e($row['alert']); ?></td></tr><?php endforeach; ?>
</tbody></table></div>
<nav class="pagination" aria-label="Send history pagination">
<?php if ($page > 1): ?><a class="link" rel="prev" href="?<?php echo e(http_build_query(['view' => $view, 'site' => $site, 'page' => $page - 1])); ?>">Previous</a><?php endif; ?>
<p class="muted"><?php echo $offset + 1; ?>–<?php echo $offset + count($history); ?> of <?php echo $totalResults; ?></p>
<?php if ($page < $lastPage): ?><a class="link" rel="next" href="?<?php echo e(http_build_query(['view' => $view, 'site' => $site, 'page' => $page + 1])); ?>">Next</a><?php endif; ?>
</nav>
<?php endif; ?></section>
<section id="alerts"><h2>Alert recipients</h2>
<p class="muted">Use one list for live and sandbox alerts. Enter one email address per line.</p>
<?php
$liveRecipients = recipients($db, false);
$sandboxRecipients = recipients($db, true);
?>
<?php if ($liveRecipients !== $sandboxRecipients): ?>
<p class="notice">Existing live and sandbox lists are still active. This field shows the live list, or the sandbox list if the live list is empty. Review the addresses before saving the shared list.</p>
<?php endif; ?>
<form method="post"><input type="hidden" name="csrf" value="<?php echo e($csrf); ?>">
<div class="fields"><div><label for="alert_recipients">Email addresses</label>
<textarea name="alert_recipients" id="alert_recipients" placeholder="team@example.com"><?php echo e(implode("\n", $liveRecipients ?: $sandboxRecipients)); ?></textarea></div></div>
<button class="primary" name="action" value="recipients">Save recipients</button></form></section>
<?php endif; ?>
</main></body></html>
