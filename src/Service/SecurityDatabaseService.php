<?php

declare(strict_types=1);

namespace App\Service;

use PDO;
use Predis\Client as RedisClient;

class SecurityDatabaseService
{
    private ?PDO $pdo = null;
    private ?RedisClient $redis = null;
    private string $projectDir;
    private string $dbDriver = 'sqlite';

    public function __construct(string $projectDir = '')
    {
        $this->projectDir = $projectDir ?: dirname(__DIR__, 2);
    }

    public function getPdo(): PDO
    {
        if ($this->pdo !== null) {
            return $this->pdo;
        }

        $pgHost = $_ENV['POSTGRES_HOST'] ?? getenv('POSTGRES_HOST') ?: '';
        $pgPort = $_ENV['POSTGRES_PORT'] ?? getenv('POSTGRES_PORT') ?: '5439';
        $pgDb   = $_ENV['POSTGRES_DB'] ?? getenv('POSTGRES_DB') ?: 'nodemcu_security';
        $pgUser = $_ENV['POSTGRES_USER'] ?? getenv('POSTGRES_USER') ?: 'inspector_admin';
        $pgPass = $_ENV['POSTGRES_PASSWORD'] ?? getenv('POSTGRES_PASSWORD') ?: 'ChangeMe_Postgres_2026!';

        if ($pgHost !== '') {
            try {
                $dsn = sprintf('pgsql:host=%s;port=%s;dbname=%s;connect_timeout=1', $pgHost, $pgPort, $pgDb);
                $this->pdo = new PDO($dsn, $pgUser, $pgPass, [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                ]);
                $this->dbDriver = 'postgresql';
                $this->ensureSchema();
                return $this->pdo;
            } catch (\Throwable) {
                // Fallback to local SQLite WAL so standalone mode always works immediately
            }
        }

        $varDir = $this->projectDir . '/var';
        if (!is_dir($varDir)) {
            @mkdir($varDir, 0775, true);
        }
        $sqlitePath = $varDir . '/security_center.db';
        $this->pdo = new PDO('sqlite:' . $sqlitePath, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $this->pdo->exec('PRAGMA journal_mode=WAL;');
        $this->pdo->exec('PRAGMA synchronous=NORMAL;');
        $this->pdo->exec('PRAGMA mmap_size=67108864;');
        $this->dbDriver = 'sqlite_wal';
        $this->ensureSchema();

        return $this->pdo;
    }

    public function getDbDriverName(): string
    {
        $this->getPdo();
        return $this->dbDriver === 'postgresql' ? 'PostgreSQL 16 + Redis O(1)' : 'SQLite WAL (64MB mmap) + Redis O(1)';
    }

    public function getRedis(): ?RedisClient
    {
        if ($this->redis !== null) {
            return $this->redis;
        }
        $redisUrl = $_ENV['REDIS_URL'] ?? getenv('REDIS_URL') ?: 'redis://127.0.0.1:6379/2';
        try {
            $client = new RedisClient($redisUrl, ['parameters' => ['timeout' => 0.4]]);
            $client->ping();
            $this->redis = $client;
        } catch (\Throwable) {
            $this->redis = null;
        }
        return $this->redis;
    }

    public function ensureSchema(): void
    {
        $pdo = $this->pdo;
        if (!$pdo) {
            return;
        }
        $autoInc = $this->dbDriver === 'postgresql' ? 'SERIAL PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';

        $pdo->exec("
            CREATE TABLE IF NOT EXISTS users (
                id {$autoInc},
                username VARCHAR(64) UNIQUE NOT NULL,
                email VARCHAR(128) NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                roles TEXT NOT NULL,
                created_at VARCHAR(32) NOT NULL
            )
        ");

        $pdo->exec("
            CREATE TABLE IF NOT EXISTS mcp_tokens (
                id {$autoInc},
                user_id INTEGER NOT NULL,
                username VARCHAR(64) NOT NULL,
                label VARCHAR(128) NOT NULL,
                token_key VARCHAR(128) UNIQUE NOT NULL,
                quota_tier VARCHAR(32) NOT NULL,
                expires_at VARCHAR(32) NULL,
                max_requests INTEGER NULL,
                used_requests INTEGER DEFAULT 0,
                last_used_at VARCHAR(32) NULL,
                is_active INTEGER DEFAULT 1,
                created_at VARCHAR(32) NOT NULL
            )
        ");

        $pdo->exec("
            CREATE TABLE IF NOT EXISTS devices (
                ip VARCHAR(45) PRIMARY KEY,
                mac VARCHAR(32) NOT NULL,
                alias VARCHAR(128) NOT NULL,
                interface_name VARCHAR(32) DEFAULT 'nodemcu_wifi',
                vendor VARCHAR(64) DEFAULT 'Generic Device',
                first_seen VARCHAR(32) NOT NULL,
                last_seen VARCHAR(32) NOT NULL,
                is_blocked INTEGER DEFAULT 0,
                spy_shield_enabled INTEGER DEFAULT 1
            )
        ");

        $pdo->exec("
            CREATE TABLE IF NOT EXISTS connections (
                id {$autoInc},
                timestamp VARCHAR(16) NOT NULL,
                created_date VARCHAR(16) NOT NULL,
                device_ip VARCHAR(45) NOT NULL,
                device_mac VARCHAR(32) NOT NULL,
                interface_name VARCHAR(32) DEFAULT 'nodemcu_wifi',
                protocol VARCHAR(32) NOT NULL,
                category VARCHAR(32) NOT NULL,
                domain VARCHAR(255) NOT NULL,
                url TEXT NOT NULL,
                payload_snippet TEXT NULL,
                user_agent TEXT NULL,
                dst_ip VARCHAR(45) NOT NULL,
                dst_port INTEGER NOT NULL,
                country_code VARCHAR(8) NOT NULL,
                country VARCHAR(64) NOT NULL,
                city VARCHAR(64) NOT NULL,
                flag VARCHAR(16) NOT NULL,
                lat REAL NOT NULL,
                lon REAL NOT NULL,
                action VARCHAR(16) DEFAULT 'ALLOWED'
            )
        ");

        $pdo->exec("
            CREATE TABLE IF NOT EXISTS block_rules (
                id {$autoInc},
                created_at VARCHAR(32) NOT NULL,
                device_ip VARCHAR(45) NOT NULL,
                rule_type VARCHAR(32) NOT NULL,
                category VARCHAR(32) DEFAULT 'tracker',
                domain VARCHAR(255) NOT NULL,
                resolved_ips TEXT NOT NULL,
                active INTEGER DEFAULT 1
            )
        ");

        $pdo->exec("
            CREATE TABLE IF NOT EXISTS global_blocklist (
                domain VARCHAR(255) PRIMARY KEY,
                category VARCHAR(32) NOT NULL,
                source VARCHAR(64) NOT NULL,
                added_at VARCHAR(32) NOT NULL
            )
        ");

        $pdo->exec("
            CREATE TABLE IF NOT EXISTS anonymizer_settings (
                setting_key VARCHAR(64) PRIMARY KEY,
                setting_value TEXT NOT NULL
            )
        ");

        // Auto-seed default admin from .env, default trackers, and sample Smart-TV/China anti-spy traffic if empty
        $userCount = (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        if ($userCount === 0) {
            $this->seedInitialData();
        }
    }

    public function seedInitialData(): void
    {
        $pdo = $this->getPdo();
        $now = date('Y-m-d H:i:s');
        $today = date('Y-m-d');

        $adminUser = $_ENV['APP_ADMIN_USERNAME'] ?? getenv('APP_ADMIN_USERNAME') ?: 'admin';
        $adminPass = $_ENV['APP_ADMIN_PASSWORD'] ?? getenv('APP_ADMIN_PASSWORD') ?: 'ChangeMe_SecurityCenter_2026!';
        $adminMail = $_ENV['APP_ADMIN_EMAIL'] ?? getenv('APP_ADMIN_EMAIL') ?: 'admin@security-center.local';

        $stmt = $pdo->prepare('INSERT INTO users (username, email, password_hash, roles, created_at) VALUES (?, ?, ?, ?, ?)');
        $stmt->execute([
            $adminUser,
            $adminMail,
            password_hash($adminPass, PASSWORD_BCRYPT),
            json_encode(['ROLE_ADMIN', 'ROLE_USER']),
            $now,
        ]);
        $adminId = (int) $pdo->lastInsertId();

        // Create default Limitless MCP token for Admin + 7d token + 5h token examples
        $tokStmt = $pdo->prepare('
            INSERT INTO mcp_tokens (user_id, username, label, token_key, quota_tier, expires_at, max_requests, used_requests, is_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        ');
        $tokStmt->execute([$adminId, $adminUser, 'Admin Mobile Phone (Limitless)', 'mcp_admin_limitless_' . substr(md5($adminUser . 'limitless'), 0, 16), 'limitless', null, null, 12, $now]);
        $tokStmt->execute([$adminId, 'operator_7d', 'Security Analyst (7 Days Quota)', 'mcp_user_7days_' . substr(md5('7d_quota'), 0, 16), '7d', date('Y-m-d H:i:s', time() + 7 * 86400), 5000, 4, $now]);
        $tokStmt->execute([$adminId, 'guest_5h', 'Temporary Mobile Remote (5 Hours Quota)', 'mcp_guest_5hours_' . substr(md5('5h_quota'), 0, 16), '5h', date('Y-m-d H:i:s', time() + 5 * 3600), 500, 1, $now]);

        // Load default_trackers.txt into global_blocklist
        $defaultTrackersFile = $this->projectDir . '/blocklists/default_trackers.txt';
        if (is_file($defaultTrackersFile)) {
            $lines = file($defaultTrackersFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
            $insG = $pdo->prepare('INSERT OR IGNORE INTO global_blocklist (domain, category, source, added_at) VALUES (?, ?, ?, ?)');
            if ($this->dbDriver === 'postgresql') {
                $insG = $pdo->prepare('INSERT INTO global_blocklist (domain, category, source, added_at) VALUES (?, ?, ?, ?) ON CONFLICT (domain) DO NOTHING');
            }
            foreach ($lines as $line) {
                $line = trim($line);
                if ($line === '' || str_starts_with($line, '#')) {
                    continue;
                }
                $parts = preg_split('/\s+/', $line);
                $dom = strtolower(trim($parts[0] ?? ''));
                $cat = $parts[1] ?? 'tracker';
                if ($dom !== '' && str_contains($dom, '.')) {
                    $insG->execute([$dom, $cat, 'default_seed', $now]);
                }
            }
        }

        // Seed realistic devices (Smart TV Samsung, Android Phone, Host Linux eth0/wlan0)
        $devices = [
            ['192.168.4.4', '02:42:ac:11:00:04', 'Samsung Smart TV (Living Room)', 'nodemcu_wifi', 'Samsung Electronics', 0, 1],
            ['192.168.4.2', '02:42:ac:11:00:02', 'Mobile-Smartphone (Wi-Fi)', 'nodemcu_wifi', 'Android Mobile', 0, 1],
            ['192.168.4.3', '02:42:ac:11:00:03', 'Linux-Workstation (eth0/wlan0)', 'eth0', 'ThinkPad / Linux Host', 0, 1],
            ['192.168.4.5', '02:42:ac:11:00:05', 'IoT Camera / Smart Plug', 'nodemcu_wifi', 'Shenzhen IoT Corp', 1, 1],
        ];
        $devStmt = $pdo->prepare('INSERT INTO devices (ip, mac, alias, interface_name, vendor, first_seen, last_seen, is_blocked, spy_shield_enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)');
        foreach ($devices as $d) {
            try {
                $devStmt->execute([$d[0], $d[1], $d[2], $d[3], $d[4], $now, $now, $d[5], $d[6]]);
            } catch (\Throwable) {
            }
        }

        // Seed pre-configured Anti-Spyware rules (Samsung ACR & China Telemetry)
        $ruleStmt = $pdo->prepare('INSERT INTO block_rules (created_at, device_ip, rule_type, category, domain, resolved_ips, active) VALUES (?, ?, ?, ?, ?, ?, 1)');
        $ruleStmt->execute([$now, '192.168.4.4', 'domain', 'SAMSUNG_ACR', 'acr0.samsungcloudsolution.com', json_encode(['203.246.84.12'])]);
        $ruleStmt->execute([$now, '192.168.4.4', 'domain', 'SAMSUNG_ACR', 'config.samsungads.com', json_encode(['15.197.142.173'])]);
        $ruleStmt->execute([$now, 'any', 'domain', 'CHINA_TELEMETRY', 'log.byteoversea.com', json_encode(['161.117.231.105'])]);
        $ruleStmt->execute([$now, '192.168.4.5', 'device', 'CHINA_TELEMETRY', '*', json_encode(['any'])]);

        // Seed live packet history with IP2Location coordinates & Wireshark DPI payload snippets
        $samples = [
            ['192.168.4.4', '02:42:ac:11:00:04', 'nodemcu_wifi', 'HTTPS/SNI', 'SAMSUNG_ACR', 'acr0.samsungcloudsolution.com', 'https://acr0.samsungcloudsolution.com/v2/tv/screen-fingerprint', 'POST /v2/tv/screen-fingerprint HTTP/1.1 | Host: acr0.samsungcloudsolution.com | Payload: {"tv_model":"QE65","acr_frame_hash":"9f8a7b..."}', 'SmartTV-Tizen/7.0', '203.246.84.12', 443, 'BLOCKED'],
            ['192.168.4.4', '02:42:ac:11:00:04', 'nodemcu_wifi', 'HTTPS/SNI', 'SAMSUNG_ACR', 'config.samsungads.com', 'https://config.samsungads.com/ads/v1/tizen-banner.json', 'GET /ads/v1/tizen-banner.json | Host: config.samsungads.com | Cookie: device_uid=TV9981', 'SmartTV-Tizen/7.0', '52.85.132.44', 443, 'BLOCKED'],
            ['192.168.4.4', '02:42:ac:11:00:04', 'nodemcu_wifi', 'HTTPS/SNI', 'WWW', 'api-global.netflix.com', 'https://api-global.netflix.com/iosui/user/10/browse', 'TLSv1.3 ClientHello SNI: api-global.netflix.com | ALPN: h2', 'Netflix-Tizen/10.2', '52.210.133.44', 443, 'ALLOWED'],
            ['192.168.4.5', '02:42:ac:11:00:05', 'nodemcu_wifi', 'HTTP POST', 'CHINA_TELEMETRY', 'iot-telemetry.cn-shanghai.aliyuncs.com', 'http://iot-telemetry.cn-shanghai.aliyuncs.com/api/v1/heartbeat', 'POST /api/v1/heartbeat | Payload: {"mac":"02:42:ac:11:00:05","lan_scan":"192.168.4.0/24","mic_status":"idle"}', 'IoT-Agent/2.1', '47.100.12.88', 80, 'BLOCKED'],
            ['192.168.4.2', '02:42:ac:11:00:02', 'nodemcu_wifi', 'HTTPS/SNI', 'CHINA_TELEMETRY', 'log.byteoversea.com', 'https://log.byteoversea.com/service/2/app_log/', 'POST /service/2/app_log/ | SNI: log.byteoversea.com | Telemetry batch (18 KB)', 'okhttp/4.11.0', '161.117.231.105', 443, 'BLOCKED'],
            ['192.168.4.2', '02:42:ac:11:00:02', 'nodemcu_wifi', 'HTTPS/SNI', 'API', 'api.spotify.com', 'https://api.spotify.com/v1/me/player/currently-playing', 'GET /v1/me/player/currently-playing | Authorization: Bearer [REDACTED]', 'Spotify/8.9.12 Android/14', '35.186.224.24', 443, 'ALLOWED'],
            ['192.168.4.3', '02:42:ac:11:00:03', 'eth0', 'HTTPS/SNI', 'API', 'api.github.com', 'https://api.github.com/repos/happy-code-time/nodemcu-wifi-inspector', 'GET /repos/happy-code-time/nodemcu-wifi-inspector | User-Agent: PerplexityBot/1.0 (Anonymized via Privoxy)', 'Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai)', '140.82.121.6', 443, 'ALLOWED'],
            ['192.168.4.3', '02:42:ac:11:00:03', 'eth0', 'HTTPS/SNI', 'WWW', 'duckduckgo.com', 'https://duckduckgo.com/?q=privacy+anti+telemetry+firewall', 'TLSv1.3 ClientHello SNI: duckduckgo.com | Tor Exit Node Masked', 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0', '52.142.124.215', 443, 'ALLOWED'],
            ['192.168.4.3', '02:42:ac:11:00:03', 'wlan0', 'HTTP GET', 'TRACKER', 'analytics.google.com', 'https://analytics.google.com/g/collect?v=2&tid=G-XXXX', 'GET /g/collect?v=2 | Blocked by O(1) Tracker Cache', 'Playwright/1.49 HeadlessChromium', '142.250.186.174', 443, 'BLOCKED'],
        ];

        $connStmt = $pdo->prepare('
            INSERT INTO connections (
                timestamp, created_date, device_ip, device_mac, interface_name,
                protocol, category, domain, url, payload_snippet, user_agent,
                dst_ip, dst_port, country_code, country, city, flag, lat, lon, action
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ');

        foreach ($samples as $s) {
            $geo = $this->geolocateIp($s[9]);
            $connStmt->execute([
                date('H:i:s'),
                $today,
                $s[0], $s[1], $s[2],
                $s[3], $s[4], $s[5], $s[6], $s[7], $s[8],
                $s[9], $s[10],
                $geo['country_code'], $geo['country'], $geo['city'], $geo['flag'], $geo['lat'], $geo['lon'],
                $s[11],
            ]);
        }

        // Default Anonymizer settings (Tor + Privoxy + Playwright/Perplexity header rotator)
        $anonDefaults = [
            'tor_enabled' => '1',
            'privoxy_enabled' => '1',
            'tor_socks_proxy' => 'socks5://127.0.0.1:9050',
            'privoxy_http_proxy' => 'http://127.0.0.1:8118',
            'rotation_strategy' => 'perplexity_playwright',
            'target_os' => PHP_OS_FAMILY,
            'block_samsung_acr' => '1',
            'block_china_telemetry' => '1',
            'active_interface' => 'nodemcu_wifi + eth0 + wlan0',
        ];
        $anonStmt = $pdo->prepare('INSERT INTO anonymizer_settings (setting_key, setting_value) VALUES (?, ?)');
        foreach ($anonDefaults as $k => $v) {
            try {
                $anonStmt->execute([$k, $v]);
            } catch (\Throwable) {
            }
        }
    }

    public function geolocateIp(string $ip): array
    {
        $homeLat = (float) ($_ENV['INSPECTOR_HOME_LAT'] ?? 52.2297);
        $homeLon = (float) ($_ENV['INSPECTOR_HOME_LON'] ?? 21.0122);

        if ($ip === '' || $this->isPrivateIp($ip)) {
            return [
                'ip' => $ip,
                'country_code' => 'LAN',
                'country' => 'Local Network (LAN)',
                'region' => 'Home Security Zone',
                'city' => 'NodeMCU / Host Gateway',
                'lat' => $homeLat,
                'lon' => $homeLon,
                'flag' => '🏠',
                'is_private' => true,
            ];
        }

        $binPath = str_contains($ip, ':')
            ? ($_ENV['IP2LOCATION_IPV6_BIN'] ?? '/var/www/html/ip2location/v6/IP2LOCATION-LITE-DB11.IPV6.BIN')
            : ($_ENV['IP2LOCATION_IPV4_BIN'] ?? '/var/www/html/ip2location/v4/IP2LOCATION-LITE-DB11.BIN');

        if (is_file($binPath) && class_exists(\IP2Location\Database::class)) {
            try {
                static $dbCache = [];
                if (!isset($dbCache[$binPath])) {
                    $dbCache[$binPath] = new \IP2Location\Database($binPath, \IP2Location\Database::FILE_IO);
                }
                $records = $dbCache[$binPath]->lookup($ip, \IP2Location\Database::ALL);
                if (is_array($records) && !empty($records['countryCode']) && $records['countryCode'] !== '-') {
                    $cc = strtoupper((string) $records['countryCode']);
                    return [
                        'ip' => $ip,
                        'country_code' => $cc,
                        'country' => (string) ($records['countryName'] ?? 'Unknown'),
                        'region' => (string) ($records['regionName'] ?? ''),
                        'city' => (string) ($records['cityName'] ?? ''),
                        'lat' => round((float) ($records['latitude'] ?? 0.0), 4),
                        'lon' => round((float) ($records['longitude'] ?? 0.0), 4),
                        'flag' => $this->countryCodeToFlag($cc),
                        'is_private' => false,
                    ];
                }
            } catch (\Throwable) {
            }
        }

        // Known fallback coordinates if DB binary is unmounted
        if (str_starts_with($ip, '47.100.')) {
            return ['ip' => $ip, 'country_code' => 'CN', 'country' => 'China', 'region' => 'Shanghai', 'city' => 'Shanghai', 'lat' => 31.2304, 'lon' => 121.4737, 'flag' => '🇨🇳', 'is_private' => false];
        }
        if (str_starts_with($ip, '203.246.')) {
            return ['ip' => $ip, 'country_code' => 'KR', 'country' => 'South Korea', 'region' => 'Seoul', 'city' => 'Seoul', 'lat' => 37.5665, 'lon' => 126.9780, 'flag' => '🇰🇷', 'is_private' => false];
        }
        if (str_starts_with($ip, '161.117.')) {
            return ['ip' => $ip, 'country_code' => 'SG', 'country' => 'Singapore', 'region' => 'Singapore', 'city' => 'Singapore', 'lat' => 1.3521, 'lon' => 103.8198, 'flag' => '🇸🇬', 'is_private' => false];
        }

        return [
            'ip' => $ip,
            'country_code' => 'US',
            'country' => 'United States',
            'region' => 'California',
            'city' => 'San Francisco',
            'lat' => 37.7749,
            'lon' => -122.4194,
            'flag' => '🇺🇸',
            'is_private' => false,
        ];
    }

    public function isPrivateIp(string $ip): bool
    {
        return !filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        );
    }

    public function countryCodeToFlag(string $code): string
    {
        if (strlen($code) !== 2) {
            return '🌐';
        }
        $code = strtoupper($code);
        return mb_chr(ord($code[0]) + 127397) . mb_chr(ord($code[1]) + 127397);
    }

    public function classifyThreatCategory(string $domain, string $url, string $countryCode): string
    {
        $d = strtolower($domain);
        $u = strtolower($url);
        if (str_contains($d, 'samsung') || str_contains($d, 'tizen') || str_contains($d, 'lgtvsdp') || str_contains($d, 'roku')) {
            return 'SAMSUNG_ACR';
        }
        if ($countryCode === 'CN' || str_contains($d, 'byteoversea') || str_contains($d, 'isnssdk') || str_contains($d, 'aliyuncs') || str_contains($d, 'miui') || str_contains($d, 'xiaomi') || str_contains($d, 'tiktok')) {
            return 'CHINA_TELEMETRY';
        }
        if (str_contains($d, 'analytics') || str_contains($d, 'telemetry') || str_contains($d, 'doubleclick') || str_contains($d, 'ads.') || str_contains($d, 'pixel')) {
            return 'TRACKER';
        }
        if (str_contains($u, '/api/') || str_contains($u, '/v1/') || str_contains($u, '/v2/') || str_starts_with($d, 'api.')) {
            return 'API';
        }
        return 'WWW';
    }

    public function generateRotatedHeaders(?string $strategy = null): array
    {
        $profiles = [
            'perplexity_ai' => [
                'profile' => 'Perplexity AI Search Crawler (Headless)',
                'User-Agent' => 'Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)',
                'Accept' => 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
                'Accept-Language' => 'en-US,en;q=0.9',
                'Sec-CH-UA' => '"Perplexity";v="128", "Chromium";v="128", "Not;A=Brand";v="24"',
                'Sec-CH-UA-Platform' => '"Linux"',
                'DNT' => '1',
                'Sec-GPC' => '1',
            ],
            'playwright_stealth' => [
                'profile' => 'Playwright Stealth Headless Chromium (macOS)',
                'User-Agent' => 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
                'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                'Accept-Language' => 'en-GB,en;q=0.8',
                'Sec-CH-UA' => '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
                'Sec-CH-UA-Platform' => '"macOS"',
                'DNT' => '1',
                'Sec-GPC' => '1',
            ],
            'tor_firefox_esr' => [
                'profile' => 'Tor Browser 14.0 (Firefox ESR المقاوم للـ Fingerprinting)',
                'User-Agent' => 'Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0',
                'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language' => 'en-US,en;q=0.5',
                'Upgrade-Insecure-Requests' => '1',
                'DNT' => '1',
                'Sec-GPC' => '1',
            ],
            'ios_safari_private' => [
                'profile' => 'iOS 18.2 Safari Private Relay (Apple iCloud Mask)',
                'User-Agent' => 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1',
                'Accept' => 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language' => 'en-US,en;q=0.9',
                'DNT' => '1',
            ],
        ];

        $keys = array_keys($profiles);
        $picked = $strategy && isset($profiles[$strategy]) ? $profiles[$strategy] : $profiles[$keys[array_rand($keys)]];
        $picked['X-Proxy-Hop'] = 'Privoxy/3.0.34 -> Tor-SOCKS5 (127.0.0.1:9050)';
        $picked['X-Circuit-ID'] = 'circuit_' . substr(bin2hex(random_bytes(6)), 0, 10);
        return $picked;
    }

    public function detectHostInterfaces(): array
    {
        $interfaces = [
            ['name' => 'nodemcu_wifi', 'type' => 'NodeMCU v3.4 Repeater (USB /dev/ttyUSB0 & PCAP :8888)', 'ip' => '192.168.4.1', 'status' => is_writable('/dev/ttyUSB0') || file_exists('/dev/ttyUSB0') ? 'ONLINE (CH340)' : 'STANDBY (Wi-Fi TCP)'],
        ];

        $out = @shell_exec('ip -o -4 addr show 2>/dev/null') ?: '';
        foreach (explode("\n", trim($out)) as $line) {
            if (preg_match('/^\d+:\s+([a-zA-Z0-9_.-]+)\s+inet\s+([0-9.]+)\/\d+/', $line, $m)) {
                $ifName = $m[1];
                $ifIp = $m[2];
                if ($ifName === 'lo') {
                    continue;
                }
                $type = str_starts_with($ifName, 'wl') ? 'Host Wi-Fi Adapter (Wireshark Live Capture)' : (str_starts_with($ifName, 'e') ? 'Host Ethernet Interface (eth0/enp)' : 'Virtual / Bridge Interface');
                $interfaces[] = [
                    'name' => $ifName,
                    'type' => $type,
                    'ip' => $ifIp,
                    'status' => 'ACTIVE',
                ];
            }
        }
        return $interfaces;
    }
}
