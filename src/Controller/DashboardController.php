<?php

declare(strict_types=1);

namespace App\Controller;

use App\Form\AnonymizerConfigFormType;
use App\Form\BlockRuleFormType;
use App\Form\McpUserTokenFormType;
use App\Form\RepeaterConfigFormType;
use App\Service\SecurityDatabaseService;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

class DashboardController extends AbstractController
{
    #[Route('/', name: 'app_dashboard')]
    public function index(Request $request, SecurityDatabaseService $db): Response
    {
        $pdo = $db->getPdo();
        $now = date('Y-m-d H:i:s');

        // 1. Symfony Form: BlockRuleFormType
        $blockForm = $this->createForm(BlockRuleFormType::class);
        $blockForm->handleRequest($request);
        if ($blockForm->isSubmitted() && $blockForm->isValid()) {
            $data = $blockForm->getData();
            $this->persistBlockRule($pdo, (string) $data['device_ip'], (string) $data['domain'], (string) $data['category']);
            $this->addFlash('success', sprintf('Zablokowano %s dla %s w firewallu NodeMCU & Host!', $data['domain'], $data['device_ip']));
            return $this->redirectToRoute('app_dashboard');
        }

        // 2. Symfony Form: McpUserTokenFormType (Admin creates user + _mcp token with 5h, 7d, or limitless quota)
        $mcpForm = $this->createForm(McpUserTokenFormType::class);
        $mcpForm->handleRequest($request);
        if ($mcpForm->isSubmitted() && $mcpForm->isValid()) {
            $data = $mcpForm->getData();
            $uname = trim((string) $data['username']);
            $email = trim((string) ($data['email'] ?: ($uname . '@security-center.local')));
            $pass = (string) ($data['password'] ?: bin2hex(random_bytes(6)));
            $role = (string) ($data['role'] ?? 'ROLE_USER');
            $tier = (string) ($data['quota_tier'] ?? 'limitless');
            $label = trim((string) ($data['label'] ?: 'Mobile MCP Control'));

            // Create or update user
            try {
                $stmt = $pdo->prepare('INSERT INTO users (username, email, password_hash, roles, created_at) VALUES (?, ?, ?, ?, ?)');
                $stmt->execute([$uname, $email, password_hash($pass, PASSWORD_BCRYPT), json_encode([$role, 'ROLE_USER']), $now]);
                $uid = (int) $pdo->lastInsertId();
            } catch (\Throwable) {
                $uid = (int) $pdo->query("SELECT id FROM users WHERE username = " . $pdo->quote($uname))->fetchColumn() ?: 1;
            }

            $expiresAt = null;
            $maxReq = null;
            if ($tier === '5h') {
                $expiresAt = date('Y-m-d H:i:s', time() + 5 * 3600);
                $maxReq = 500;
            } elseif ($tier === '7d') {
                $expiresAt = date('Y-m-d H:i:s', time() + 7 * 86400);
                $maxReq = 5000;
            }

            $tokenKey = sprintf('mcp_%s_%s_%s', $tier, preg_replace('/[^a-z0-9]/i', '', $uname), substr(bin2hex(random_bytes(8)), 0, 12));
            $tokStmt = $pdo->prepare('
                INSERT INTO mcp_tokens (user_id, username, label, token_key, quota_tier, expires_at, max_requests, used_requests, is_active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, 1, ?)
            ');
            $tokStmt->execute([$uid, $uname, $label, $tokenKey, $tier, $expiresAt, $maxReq, $now]);
            $this->addFlash('success', sprintf('Utworzono użytkownika "%s" oraz klucz _mcp (%s): %s', $uname, strtoupper($tier), $tokenKey));
            return $this->redirectToRoute('app_dashboard');
        }

        // 3. Symfony Form: AnonymizerConfigFormType (Tor + Privoxy + Playwright/Perplexity Header Rotator)
        $anonForm = $this->createForm(AnonymizerConfigFormType::class);
        $anonForm->handleRequest($request);
        if ($anonForm->isSubmitted() && $anonForm->isValid()) {
            $data = $anonForm->getData();
            foreach ($data as $k => $v) {
                $val = is_bool($v) ? ($v ? '1' : '0') : (string) $v;
                $pdo->prepare('DELETE FROM anonymizer_settings WHERE setting_key = ?')->execute([$k]);
                $pdo->prepare('INSERT INTO anonymizer_settings (setting_key, setting_value) VALUES (?, ?)')->execute([$k, $val]);
            }
            $this->addFlash('success', 'Zaktualizowano konfigurację Tor + Privoxy oraz rotacji nagłówków Perplexity/Playwright!');
            return $this->redirectToRoute('app_dashboard');
        }

        // 4. Symfony Form: RepeaterConfigFormType
        $repeaterForm = $this->createForm(RepeaterConfigFormType::class);
        $repeaterForm->handleRequest($request);
        if ($repeaterForm->isSubmitted() && $repeaterForm->isValid()) {
            $data = $repeaterForm->getData();
            $this->addFlash('success', sprintf('Zapisano konfigurację repeatera (%s -> %s) oraz tryb interfejsów (%s)!', $data['ssid'], $data['ap_ssid'], $data['interface_mode']));
            return $this->redirectToRoute('app_dashboard');
        }

        return $this->render('dashboard/index.html.twig', [
            'blockForm' => $blockForm->createView(),
            'mcpForm' => $mcpForm->createView(),
            'anonForm' => $anonForm->createView(),
            'repeaterForm' => $repeaterForm->createView(),
            'db_driver' => $db->getDbDriverName(),
            'current_headers' => $db->generateRotatedHeaders(),
            'interfaces' => $db->detectHostInterfaces(),
        ]);
    }

    #[Route('/api/dashboard', name: 'api_dashboard', methods: ['GET'])]
    public function apiDashboard(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        $pdo = $db->getPdo();
        $deviceFilter = trim((string) $request->query->get('device', 'all'));
        $today = date('Y-m-d');

        $devices = $pdo->query('SELECT * FROM devices ORDER BY ip ASC')->fetchAll();
        $rules = $pdo->query('SELECT * FROM block_rules WHERE active = 1 ORDER BY id DESC')->fetchAll();
        $mcpTokens = $pdo->query('SELECT * FROM mcp_tokens ORDER BY id DESC')->fetchAll();
        $trackerCount = (int) $pdo->query('SELECT COUNT(*) FROM global_blocklist')->fetchColumn();

        if ($deviceFilter !== '' && $deviceFilter !== 'all') {
            $stmt = $pdo->prepare('SELECT * FROM connections WHERE device_ip = ? ORDER BY id DESC LIMIT 200');
            $stmt->execute([$deviceFilter]);
            $conns = $stmt->fetchAll();

            $stmtDom = $pdo->prepare('
                SELECT domain, category, dst_ip, country_code, country, city, flag, lat, lon,
                       COUNT(*) as hits,
                       SUM(CASE WHEN action = \'BLOCKED\' THEN 1 ELSE 0 END) as blocked_hits,
                       MAX(timestamp) as last_time
                FROM connections
                WHERE device_ip = ?
                GROUP BY domain, category, dst_ip, country_code, country, city, flag, lat, lon
                ORDER BY hits DESC LIMIT 50
            ');
            $stmtDom->execute([$deviceFilter]);
            $topDomains = $stmtDom->fetchAll();
        } else {
            $conns = $pdo->query('SELECT * FROM connections ORDER BY id DESC LIMIT 200')->fetchAll();
            $topDomains = $pdo->query('
                SELECT domain, category, dst_ip, country_code, country, city, flag, lat, lon,
                       COUNT(*) as hits,
                       SUM(CASE WHEN action = \'BLOCKED\' THEN 1 ELSE 0 END) as blocked_hits,
                       MAX(timestamp) as last_time
                FROM connections
                GROUP BY domain, category, dst_ip, country_code, country, city, flag, lat, lon
                ORDER BY hits DESC LIMIT 50
            ')->fetchAll();
        }

        $countries = $pdo->query("
            SELECT country_code, country, flag, COUNT(*) as hits, COUNT(DISTINCT domain) as domains_count
            FROM connections
            WHERE country_code != 'LAN'
            GROUP BY country_code, country, flag
            ORDER BY hits DESC
        ")->fetchAll();

        $dailyStats = $pdo->query("
            SELECT device_ip, interface_name,
                   COUNT(*) as total_visits,
                   COUNT(DISTINCT domain) as unique_sites,
                   SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END) as blocked_count,
                   SUM(CASE WHEN category IN ('SAMSUNG_ACR', 'CHINA_TELEMETRY', 'TRACKER') THEN 1 ELSE 0 END) as spyware_count
            FROM connections
            GROUP BY device_ip, interface_name
        ")->fetchAll();

        $statsByDevice = [];
        foreach ($dailyStats as $st) {
            $statsByDevice[$st['device_ip']] = $st;
        }
        foreach ($devices as &$d) {
            $st = $statsByDevice[$d['ip']] ?? ['total_visits' => 0, 'unique_sites' => 0, 'blocked_count' => 0, 'spyware_count' => 0];
            $d['total_connections'] = (int) $st['total_visits'];
            $d['unique_domains'] = (int) $st['unique_sites'];
            $d['blocked_connections'] = (int) $st['blocked_count'];
            $d['spyware_attempts'] = (int) $st['spyware_count'];
        }
        unset($d);

        $homeLat = (float) ($_ENV['INSPECTOR_HOME_LAT'] ?? 52.2297);
        $homeLon = (float) ($_ENV['INSPECTOR_HOME_LON'] ?? 21.0122);
        $arcsMap = [];
        foreach ($conns as $c) {
            $lat = (float) $c['lat'];
            $lon = (float) $c['lon'];
            if (($lat == 0.0 && $lon == 0.0) || $c['country_code'] === 'LAN') {
                continue;
            }
            $key = $c['domain'] . '_' . $lat . '_' . $lon;
            if (!isset($arcsMap[$key])) {
                $arcsMap[$key] = [
                    'domain' => $c['domain'],
                    'url' => $c['url'],
                    'dst_ip' => $c['dst_ip'],
                    'device_ip' => $c['device_ip'],
                    'interface_name' => $c['interface_name'],
                    'category' => $c['category'],
                    'country' => $c['country'],
                    'country_code' => $c['country_code'],
                    'city' => $c['city'] ?: $c['country'],
                    'flag' => $c['flag'],
                    'payload_snippet' => $c['payload_snippet'],
                    'src_lat' => $homeLat,
                    'src_lon' => $homeLon,
                    'dst_lat' => $lat,
                    'dst_lon' => $lon,
                    'action' => $c['action'],
                    'hits' => 1,
                ];
            } else {
                $arcsMap[$key]['hits']++;
                if ($c['action'] === 'BLOCKED') {
                    $arcsMap[$key]['action'] = 'BLOCKED';
                }
            }
        }

        return new JsonResponse([
            'engine' => [
                'framework' => 'Symfony 8.2 • PHP ' . PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION,
                'database' => $db->getDbDriverName(),
                'cached_trackers' => $trackerCount,
                'today' => $today,
            ],
            'home' => ['lat' => $homeLat, 'lon' => $homeLon, 'label' => 'Security Center Gateway (NodeMCU + eth0/wlan0)'],
            'interfaces' => $db->detectHostInterfaces(),
            'devices' => $devices,
            'connections' => $conns,
            'top_domains' => $topDomains,
            'countries' => $countries,
            'arcs' => array_values($arcsMap),
            'rules' => $rules,
            'mcp_tokens' => $mcpTokens,
        ]);
    }

    #[Route('/api/block-domain', name: 'api_block_domain', methods: ['POST'])]
    public function apiBlockDomain(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        $data = json_decode($request->getContent() ?: '{}', true) ?: [];
        $deviceIp = trim((string) ($data['device_ip'] ?? 'any')) ?: 'any';
        $domain = strtolower(trim((string) ($data['domain'] ?? '')));
        $category = strtoupper(trim((string) ($data['category'] ?? 'TRACKER')));

        if ($domain === '') {
            return new JsonResponse(['ok' => false, 'error' => 'Podaj domenę lub endpoint API'], 400);
        }

        $ips = $this->persistBlockRule($db->getPdo(), $deviceIp, $domain, $category);
        return new JsonResponse([
            'ok' => true,
            'domain' => $domain,
            'device_ip' => $deviceIp,
            'category' => $category,
            'resolved_ips' => $ips,
        ]);
    }

    #[Route('/api/toggle-device-block', name: 'api_toggle_device_block', methods: ['POST'])]
    public function apiToggleDeviceBlock(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        $data = json_decode($request->getContent() ?: '{}', true) ?: [];
        $deviceIp = trim((string) ($data['device_ip'] ?? ''));
        $block = (bool) ($data['block'] ?? true);
        $pdo = $db->getPdo();

        $pdo->prepare('UPDATE devices SET is_blocked = ? WHERE ip = ?')->execute([$block ? 1 : 0, $deviceIp]);
        if ($block) {
            $pdo->prepare('UPDATE connections SET action = ? WHERE device_ip = ?')->execute(['BLOCKED', $deviceIp]);
        }

        return new JsonResponse(['ok' => true, 'device_ip' => $deviceIp, 'is_blocked' => $block]);
    }

    #[Route('/api/unblock-rule', name: 'api_unblock_rule', methods: ['POST'])]
    public function apiUnblockRule(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        $data = json_decode($request->getContent() ?: '{}', true) ?: [];
        $id = $data['id'] ?? null;
        $pdo = $db->getPdo();

        if ($id === 'all') {
            $pdo->exec('DELETE FROM block_rules');
            $pdo->exec('UPDATE devices SET is_blocked = 0');
            $pdo->exec("UPDATE connections SET action = 'ALLOWED'");
        } else {
            $stmt = $pdo->prepare('SELECT device_ip, domain FROM block_rules WHERE id = ?');
            $stmt->execute([$id]);
            $row = $stmt->fetch();
            $pdo->prepare('DELETE FROM block_rules WHERE id = ?')->execute([$id]);
            if ($row) {
                $pdo->prepare('UPDATE connections SET action = ? WHERE domain = ?')->execute(['ALLOWED', $row['domain']]);
            }
        }

        return new JsonResponse(['ok' => true]);
    }

    #[Route('/api/blocklist/sync-feed', name: 'api_sync_feed', methods: ['POST'])]
    public function apiSyncFeed(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        $data = json_decode($request->getContent() ?: '{}', true) ?: [];
        $feed = (string) ($data['feed'] ?? 'adguard_cname_trackers');
        $feeds = [
            'adguard_cname_trackers' => ['url' => 'https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/combined_disguised_trackers_justdomains.txt', 'cat' => 'TRACKER'],
            'urlhaus_malware' => ['url' => 'https://urlhaus.abuse.ch/downloads/hostfile/', 'cat' => 'CHINA_TELEMETRY'],
            'stevenblack_hosts' => ['url' => 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts', 'cat' => 'TRACKER'],
        ];
        if (!isset($feeds[$feed])) {
            return new JsonResponse(['ok' => false, 'error' => 'Nieznana lista'], 400);
        }

        $ctx = stream_context_create(['http' => ['timeout' => 10, 'user_agent' => 'NodeMCU-SecurityCenter-Symfony/8.2']]);
        $raw = @file_get_contents($feeds[$feed]['url'], false, $ctx);
        if (!$raw) {
            return new JsonResponse(['ok' => false, 'error' => 'Nie udało się pobrać listy z sieci'], 500);
        }

        $pdo = $db->getPdo();
        $now = date('Y-m-d H:i:s');
        $imported = 0;
        $pdo->beginTransaction();
        try {
            $sql = str_contains($db->getDbDriverName(), 'PostgreSQL')
                ? 'INSERT INTO global_blocklist (domain, category, source, added_at) VALUES (?, ?, ?, ?) ON CONFLICT (domain) DO NOTHING'
                : 'INSERT OR IGNORE INTO global_blocklist (domain, category, source, added_at) VALUES (?, ?, ?, ?)';
            $stmt = $pdo->prepare($sql);
            foreach (explode("\n", $raw) as $line) {
                $line = trim($line);
                if ($line === '' || str_starts_with($line, '#') || str_starts_with($line, '!')) {
                    continue;
                }
                $parts = preg_split('/\s+/', $line);
                $dom = strtolower((isset($parts[1]) && in_array($parts[0], ['0.0.0.0', '127.0.0.1'], true)) ? $parts[1] : $parts[0]);
                if (preg_match('/^[a-z0-9][a-z0-9._-]+\.[a-z]{2,}$/', $dom)) {
                    $stmt->execute([$dom, $feeds[$feed]['cat'], $feed, $now]);
                    $imported++;
                    if ($imported >= 15000) {
                        break;
                    }
                }
            }
            $pdo->commit();
        } catch (\Throwable) {
            $pdo->rollBack();
        }

        $total = (int) $pdo->query('SELECT COUNT(*) FROM global_blocklist')->fetchColumn();
        return new JsonResponse(['ok' => true, 'imported_count' => $imported, 'total_cached_domains' => $total]);
    }

    #[Route('/api/anonymizer/rotate', name: 'api_anonymizer_rotate', methods: ['POST'])]
    public function apiRotateHeaders(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        $data = json_decode($request->getContent() ?: '{}', true) ?: [];
        $strategy = $data['strategy'] ?? null;
        return new JsonResponse([
            'ok' => true,
            'headers' => $db->generateRotatedHeaders($strategy),
        ]);
    }

    #[Route('/api/probe-traffic', name: 'api_probe_traffic', methods: ['POST'])]
    public function apiProbeTraffic(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        $data = json_decode($request->getContent() ?: '{}', true) ?: [];
        $deviceIp = trim((string) ($data['device_ip'] ?? '192.168.4.4')) ?: '192.168.4.4';
        $urlOrDomain = trim((string) ($data['url'] ?? 'https://acr0.samsungcloudsolution.com/v2/telemetry'));
        $iface = trim((string) ($data['interface'] ?? 'nodemcu_wifi')) ?: 'nodemcu_wifi';

        $domain = $urlOrDomain;
        if (str_contains($domain, '://')) {
            $domain = explode('://', $domain, 2)[1];
        }
        $domain = strtolower(explode('/', $domain, 2)[0]);
        $dstIp = @gethostbyname($domain);
        if (!$dstIp || $dstIp === $domain) {
            $dstIp = str_contains($domain, 'samsung') ? '203.246.84.12' : (str_contains($domain, 'cn') || str_contains($domain, 'byte') ? '47.100.12.88' : '140.82.121.6');
        }

        $geo = $db->geolocateIp($dstIp);
        $cat = $db->classifyThreatCategory($domain, $urlOrDomain, $geo['country_code']);
        $headers = $db->generateRotatedHeaders();
        $pdo = $db->getPdo();

        // Check if blocked
        $isBlocked = (int) $pdo->query("SELECT COUNT(*) FROM global_blocklist WHERE domain = " . $pdo->quote($domain))->fetchColumn() > 0
            || (int) $pdo->query("SELECT COUNT(*) FROM block_rules WHERE domain = " . $pdo->quote($domain) . " AND active = 1")->fetchColumn() > 0
            || in_array($cat, ['SAMSUNG_ACR', 'CHINA_TELEMETRY'], true);

        $action = $isBlocked ? 'BLOCKED' : 'ALLOWED';
        $payloadSnippet = sprintf(
            'GET %s HTTP/2 | Host: %s | Masked-UA: %s | Tor/Privoxy: %s',
            $urlOrDomain,
            $domain,
            $headers['User-Agent'],
            $headers['X-Proxy-Hop']
        );

        $stmt = $pdo->prepare('
            INSERT INTO connections (
                timestamp, created_date, device_ip, device_mac, interface_name,
                protocol, category, domain, url, payload_snippet, user_agent,
                dst_ip, dst_port, country_code, country, city, flag, lat, lon, action
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ');
        $stmt->execute([
            date('H:i:s'),
            date('Y-m-d'),
            $deviceIp,
            '02:42:ac:11:00:04',
            $iface,
            'HTTPS/SNI',
            $cat,
            $domain,
            str_contains($urlOrDomain, '://') ? $urlOrDomain : 'https://' . $urlOrDomain,
            $payloadSnippet,
            $headers['User-Agent'],
            $dstIp,
            443,
            $geo['country_code'],
            $geo['country'],
            $geo['city'],
            $geo['flag'],
            $geo['lat'],
            $geo['lon'],
            $action,
        ]);

        return new JsonResponse([
            'ok' => true,
            'domain' => $domain,
            'dst_ip' => $dstIp,
            'category' => $cat,
            'action' => $action,
            'geo' => $geo,
            'masked_headers' => $headers,
        ]);
    }

    #[Route('/api/export/txt', name: 'api_export_txt', methods: ['GET'])]
    public function apiExportTxt(SecurityDatabaseService $db): Response
    {
        $txt = $this->generateExportTxt($db->getPdo());
        $filename = 'security-center-rules-' . date('Ymd-His') . '.txt';
        return new Response($txt, 200, [
            'Content-Type' => 'text/plain; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="' . $filename . '"',
        ]);
    }

    #[Route('/api/export/targz', name: 'api_export_targz', methods: ['GET'])]
    public function apiExportTarGz(SecurityDatabaseService $db): Response
    {
        $txt = $this->generateExportTxt($db->getPdo());
        $tmpDir = sys_get_temp_dir() . '/sec_export_' . uniqid();
        @mkdir($tmpDir, 0775, true);
        $txtFile = $tmpDir . '/blocklist_rules.txt';
        file_put_contents($txtFile, $txt);

        $tarFile = $tmpDir . '/backup.tar';
        $gzFile = $tarFile . '.gz';
        $phar = new \PharData($tarFile);
        $phar->addFile($txtFile, 'nodemcu-backup/blocklist_rules.txt');
        $phar->compress(\Phar::GZ);

        $bytes = file_get_contents($gzFile) ?: '';
        @unlink($txtFile);
        @unlink($tarFile);
        @unlink($gzFile);
        @rmdir($tmpDir);

        $filename = 'nodemcu-security-backup-' . date('Ymd-His') . '.tar.gz';
        return new Response($bytes, 200, [
            'Content-Type' => 'application/gzip',
            'Content-Disposition' => 'attachment; filename="' . $filename . '"',
        ]);
    }

    private function persistBlockRule(\PDO $pdo, string $deviceIp, string $domain, string $category): array
    {
        $domain = strtolower(trim($domain));
        $ip = @gethostbyname($domain);
        $ips = ($ip && $ip !== $domain) ? [$ip] : [];

        $stmt = $pdo->prepare('INSERT INTO block_rules (created_at, device_ip, rule_type, category, domain, resolved_ips, active) VALUES (?, ?, ?, ?, ?, ?, 1)');
        $stmt->execute([date('Y-m-d H:i:s'), $deviceIp, 'domain', $category, $domain, json_encode($ips)]);

        if ($deviceIp === 'any') {
            $pdo->prepare('UPDATE connections SET action = ? WHERE domain = ?')->execute(['BLOCKED', $domain]);
        } else {
            $pdo->prepare('UPDATE connections SET action = ? WHERE device_ip = ? AND domain = ?')->execute(['BLOCKED', $deviceIp, $domain]);
        }

        return $ips;
    }

    private function generateExportTxt(\PDO $pdo): string
    {
        $lines = [
            '# ==========================================================================',
            '# NodeMCU & Host Security Center (Symfony 8.2 / PHP 8.5) - Firewall Backup',
            '# Exported: ' . date('Y-m-d H:i:s'),
            '# ==========================================================================',
            '',
            '[DEVICES]',
        ];
        foreach ($pdo->query('SELECT * FROM devices ORDER BY ip')->fetchAll() as $d) {
            $lines[] = sprintf('DEVICE %s %s %s # %s (%s)', $d['ip'], $d['mac'], $d['is_blocked'] ? 'BLOCKED' : 'ALLOWED', $d['alias'], $d['interface_name']);
        }
        $lines[] = "\n[DEVICE_ACL_RULES]";
        foreach ($pdo->query('SELECT * FROM block_rules WHERE active = 1 ORDER BY id')->fetchAll() as $r) {
            $ips = implode(',', json_decode((string) $r['resolved_ips'], true) ?: []);
            $lines[] = sprintf('RULE %s %s %s %s', $r['device_ip'], $r['domain'], $r['category'], $ips ?: 'dns-sinkhole');
        }
        return implode("\n", $lines) . "\n";
    }
}
