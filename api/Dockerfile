FROM composer:2 AS dependencies
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --prefer-dist --no-interaction --no-progress --optimize-autoloader

FROM php:8.4-apache
RUN php -r 'exit(class_exists("PDO") && in_array("sqlite", PDO::getAvailableDrivers(), true) && extension_loaded("openssl") ? 0 : 1);' \
    && install -d -m 0700 -o www-data -g www-data /var/lib/mail-monitor \
    && printf '%s\n' '<Directory "/var/www/html/vendor">' '    Require all denied' '</Directory>' > /etc/apache2/conf-available/mail-monitor.conf \
    && a2enconf mail-monitor
COPY --from=dependencies /app/vendor /var/www/html/vendor
COPY index.php /var/www/html/index.php
ENV MAIL_MONITOR_DB=/var/lib/mail-monitor/events.sqlite
