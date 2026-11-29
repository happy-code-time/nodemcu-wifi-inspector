FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    software-properties-common \
    ca-certificates \
    curl \
    git \
    unzip \
    nginx \
    supervisor \
    tor \
    privoxy \
    tcpdump \
    netcat-openbsd \
    iproute2 \
    python3 \
    python3-serial \
    && add-apt-repository -y ppa:ondrej/php \
    && apt-get update && apt-get install -y --no-install-recommends \
    php8.5-fpm \
    php8.5-cli \
    php8.5-pgsql \
    php8.5-sqlite3 \
    php8.5-redis \
    php8.5-curl \
    php8.5-intl \
    php8.5-mbstring \
    php8.5-xml \
    php8.5-zip \
    php8.5-bcmath \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /var/www/html

COPY docker/nginx/default.conf /etc/nginx/sites-available/default
COPY . /var/www/html

RUN composer install --no-interaction --optimize-autoloader || true

EXPOSE 80

CMD ["bash", "-c", "service php8.5-fpm start && php bin/console app:setup:init --no-interaction || true && nginx -g 'daemon off;'"]
