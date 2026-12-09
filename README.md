# Candid Mail Monitor

WP Mail SMTP continues sending website mail. A small WordPress add-on reports YES or NO to a shared dashboard for each site. The first observed live failure and the first failure after a recovery each trigger one alert. Sandbox checks have their own history and share the alert recipient list.

## Install the dashboard

The application is one file, `api/index.php`, with PHPMailer installed via Composer to send authenticated SMTP. Use a PHP 8.2+ host with PDO SQLite and OpenSSL. Serve the application over HTTPS and use a private writable directory outside the web root for the database. Set the variables in `api/settings.env.example` on the server, then run `composer install --no-dev --optimize-autoloader` in the API directory. If the host uses a reverse proxy, keep HTTPS enforced at the proxy. Set a random registration token of at least 32 characters as MAIL_MONITOR_REGISTRATION_TOKEN. Sites registered manually can remain in MAIL_MONITOR_SITES.

Open **WordPress Mail Monitor**, sign in, and enter the approved test inbox under **Alert recipients**. The same list receives live and sandbox alerts. Enter one email address per line.

## Connect a WordPress site

Before distributing the plugin, configure the WordPress environment by defining `CANDID_MONITOR_URL` and `CANDID_MONITOR_REGISTRATION_TOKEN` in the private WordPress configuration. Use the same token as the dashboard. Each new installation generates its own signing key during enrollment. Existing valid connections are reused.

1. Keep the site's installed WP Mail SMTP plugin and its connected mailer.
2. Upload and activate `candid-mail-monitor.zip` in the normal WordPress plugin screen. If you're updating the old recovery demo, deactivate **Candid Email Recovery** before using the monitoring add-on. Preserve any old queue data that still needs to be reconciled.
3. Open **Settings → Mail Monitor** to see the automatically registered site ID.
4. Send a test email from **WP Mail SMTP → Tools** on a test site and look for **YES** under **Live mail**. Check **Sandbox tests** separately.

## Demo a failure safely

1. In WordPress, open **Settings → Mail Monitor** and click **Simulate mail failure**.
2. In the dashboard, open **Sandbox tests**. The selected site should show **NO · Failed**, the time in IST, and whether the separate SMTP server accepted the alert.
3. Open the test inbox. The alert subject starts with **[Sandbox]**. The simulation blocks only the synthetic WordPress email and exercises the same signed reporting path used for real mail results.

WordPress sends the site ID, timestamp, YES/NO result, event ID for deduplication, and a sandbox flag. New failure reports also include the reporting source and a numeric mailer exception code when available. The plugin sends no email subject, body, recipient, attachment, or raw error text. Deploy the API update before installing a plugin build that sends failure details. Success means the mailer accepted the send attempt. The dashboard tracks attempts, so a site that hasn't sent any mail has no recent result. History is limited to 30 days. WordPress cron retries failed API requests. A temporary alert SMTP failure is visible on the dashboard.

WordPress integration uses [mail outcome hooks](https://developer.wordpress.org/reference/functions/wp_mail/) and [WP Mail SMTP's mail catcher events](https://github.com/awesomemotive/WP-Mail-SMTP/blob/master/src/MailCatcherTrait.php), so it does not depend on reading a particular installed edition's email log tables.

## Container hosting

For a PHP container host such as Coolify, the `api` directory is the build context. The Dockerfile serves the dashboard and API on port 80. Mount a persistent writable directory at `/var/lib/mail-monitor`, set `MAIL_MONITOR_DB=/var/lib/mail-monitor/events.sqlite`, configure the other variables at runtime, and attach an HTTPS domain. Use a single instance with SQLite. Deploy the WordPress add-on to a separate staging WordPress site for the sandbox walkthrough.

## Standalone HTML email sample

The CLI sample in examples/send-html-mail.php uses PHP mail() for HTML email and sends a signed failure report to the same dashboard. Add a dedicated sample site in MAIL_MONITOR_SITES. Set CANDID_MONITOR_URL, CANDID_MONITOR_SITE and CANDID_MONITOR_KEY in the sample's private environment. The endpoint should be the dashboard URL without a query string.

Run php examples/send-html-mail.php --simulate-failure to exercise Sandbox tests without sending mail. For a real test, set DEMO_MAIL_FROM and the approved DEMO_MAIL_TO address and run without the flag. The host needs a configured mail transport for mail() and PHP cURL for reporting. The sample only reports failures.
