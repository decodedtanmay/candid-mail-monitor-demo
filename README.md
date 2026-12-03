# Candid Mail Monitor

WP Mail SMTP continues sending website mail. A small WordPress add-on reports YES or NO to a shared dashboard for each site. The first observed live failure and the first failure after a recovery each trigger one alert. Sandbox checks have their own history and recipient list.

## Install the dashboard

The application is one file, `api/index.php`, with PHPMailer installed via Composer to send authenticated SMTP. Use a PHP 8.2+ host with PDO SQLite and OpenSSL. Serve the application over HTTPS and use a private writable directory outside the web root for the database. Set the variables in `api/settings.env.example` on the server, then run `composer install --no-dev --optimize-autoloader` in the API directory. If the host uses a reverse proxy, keep HTTPS enforced at the proxy. Set up a distinct randomly generated signing key for each site.

Open **WordPress Mail Monitor**, sign in with the dashboard password, and add your own test addresses under **Sandbox recipients**. Leave **Live recipients** blank while setting up the demo. Each list accepts one address per line. Only add the team's real alert addresses when going live.

## Connect a WordPress site

1. Keep the site's installed WP Mail SMTP plugin and its connected mailer.
2. Upload and activate `candid-mail-monitor.zip` in the normal WordPress plugin screen. If you're updating the old recovery demo, deactivate **Candid Email Recovery** before using the monitoring add-on. Preserve any old queue data that still needs to be reconciled.
3. Open **Settings → Mail Monitor**. Enter the dashboard URL, the site's ID, and its matching connection key. Save.
4. Send a test email from **WP Mail SMTP → Tools** on a test site and look for **YES** under **Live mail**. Check **Sandbox tests** separately.

## Demo a failure safely

1. In WordPress, open **Settings → Mail Monitor** and click **Simulate mail failure**.
2. In the dashboard, open **Sandbox tests**. The selected site should show **NO · Failed**, the time in IST, and whether the separate SMTP server accepted the alert.
3. Open the test inbox. The alert subject starts with **[Sandbox]**. The simulation blocks only the synthetic WordPress email and exercises the same signed reporting path used for real mail results.

WordPress sends the site ID, timestamp, YES/NO result, event ID for deduplication, and a sandbox flag. It sends no email subject, body, recipient, attachment, or error text. Success means the mailer accepted the send attempt. The dashboard tracks attempts, so a site that hasn't sent any mail has no recent result. History is limited to 30 days. WordPress cron retries failed API requests. A temporary alert SMTP failure is visible on the dashboard.

WordPress integration uses [mail outcome hooks](https://developer.wordpress.org/reference/functions/wp_mail/) and [WP Mail SMTP's mail catcher events](https://github.com/awesomemotive/WP-Mail-SMTP/blob/master/src/MailCatcherTrait.php), so it does not depend on reading a particular installed edition's email log tables.

## Container hosting

For a PHP container host such as Coolify, the `api` directory is the build context. The Dockerfile serves the dashboard and API on port 80. Mount a persistent writable directory at `/var/lib/mail-monitor`, set `MAIL_MONITOR_DB=/var/lib/mail-monitor/events.sqlite`, configure the other variables at runtime, and attach an HTTPS domain. Use a single instance with SQLite. Deploy the WordPress add-on to a separate staging WordPress site for the sandbox walkthrough.
