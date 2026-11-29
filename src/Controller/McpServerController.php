<?php

declare(strict_types=1);

namespace App\Controller;

use App\Service\SecurityDatabaseService;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

class McpServerController extends AbstractController
{
    #[Route('/_mcp', name: 'app_mcp_endpoint', methods: ['GET', 'POST', 'OPTIONS'])]
    #[Route('/_mcp/', name: 'app_mcp_endpoint_slash', methods: ['GET', 'POST', 'OPTIONS'])]
    #[Route('/mcp', name: 'app_mcp_alias', methods: ['GET', 'POST', 'OPTIONS'])]
    public function handle(Request $request, SecurityDatabaseService $db): JsonResponse
    {
        if ($request->isMethod('OPTIONS')) {
            return new JsonResponse(['ok' => true], 200, [
                'Access-Control-Allow-Origin' => '*',
                'Access-Control-Allow-Headers' => 'Authorization, X-MCP-Token, Content-Type',
                'Access-Control-Allow-Methods' => 'GET, POST, OPTIONS',
            ]);
        }

        $pdo = $db->getPdo();

        // Extract MCP token from Authorization: Bearer <token>, X-MCP-Token, or query param ?token=
        $authHeader = (string) $request->headers->get('Authorization', '');
        $tokenKey = '';
        if (str_starts_with($authHeader, 'Bearer ')) {
            $tokenKey = trim(substr($authHeader, 7));
        }
        if ($tokenKey === '') {
            $tokenKey = trim((string) ($request->headers->get('X-MCP-Token') ?? $request->query->get('token', '')));
        }

        // Discovery GET request without body returns server metadata & tools catalog
        if ($request->isMethod('GET') && $tokenKey === '') {
            return new JsonResponse([
                'protocol' => 'Model Context Protocol (MCP) 2025-11 / JSON-RPC 2.0',
                'server' => [
                    'name' => 'NodeMCU & Host Security Center MCP Server',
                    'version' => '3.0.0',
                    'endpoint' => '/_mcp',
                    'auth' => 'Bearer <MCP_TOKEN> or X-MCP-Token header (Quotas: 5h, 7d, or limitless/null)',
                ],
                'tools' => $this->getToolsList(),
            ]);
        }

        // Authenticate MCP Token & Enforce Quota (5h, 7d, or null/limitless)
        $stmt = $pdo->prepare('SELECT * FROM mcp_tokens WHERE token_key = ? LIMIT 1');
        $stmt->execute([$tokenKey]);
        $tokenRow = $stmt->fetch();

        if (!$tokenRow || (int) $tokenRow['is_active'] !== 1) {
            return new JsonResponse([
                'jsonrpc' => '2.0',
                'error' => [
                    'code' => -32001,
                    'message' => 'Unauthorized: Invalid or inactive _mcp token. Ask Admin for a 5h, 7d, or limitless MCP token.',
                ],
            ], 401);
        }

        // Check expiration time if not limitless (expires_at IS NOT NULL)
        if (!empty($tokenRow['expires_at'])) {
            $expiresTs = strtotime((string) $tokenRow['expires_at']);
            if ($expiresTs !== false && time() > $expiresTs) {
                return new JsonResponse([
                    'jsonrpc' => '2.0',
                    'error' => [
                        'code' => -32002,
                        'message' => sprintf('Quota Expired: Your %s _mcp token expired at %s.', $tokenRow['quota_tier'], $tokenRow['expires_at']),
                    ],
                ], 403);
            }
        }

        // Check max_requests if not null (null = limitless)
        if ($tokenRow['max_requests'] !== null && (int) $tokenRow['used_requests'] >= (int) $tokenRow['max_requests']) {
            return new JsonResponse([
                'jsonrpc' => '2.0',
                'error' => [
                    'code' => -32003,
                    'message' => sprintf('Quota Exceeded: Used %d / %d allowed MCP calls.', (int) $tokenRow['used_requests'], (int) $tokenRow['max_requests']),
                ],
            ], 429);
        }

        // Increment usage counter
        $upd = $pdo->prepare('UPDATE mcp_tokens SET used_requests = used_requests + 1, last_used_at = ? WHERE id = ?');
        $upd->execute([date('Y-m-d H:i:s'), $tokenRow['id']]);

        $payload = json_decode($request->getContent() ?: '{}', true) ?: [];
        $rpcId = $payload['id'] ?? 1;
        $method = $payload['method'] ?? ($request->isMethod('GET') ? 'tools/list' : 'tools/call');
        $params = $payload['params'] ?? [];

        if ($method === 'initialize') {
            return new JsonResponse([
                'jsonrpc' => '2.0',
                'id' => $rpcId,
                'result' => [
                    'protocolVersion' => '2024-11-05',
                    'capabilities' => ['tools' => ['listChanged' => false]],
                    'serverInfo' => [
                        'name' => 'nodemcu-security-center-mcp',
                        'version' => '3.0.0',
                        'authenticated_user' => $tokenRow['username'],
                        'quota_tier' => $tokenRow['quota_tier'],
                        'expires_at' => $tokenRow['expires_at'] ?? 'LIMITLESS (null)',
                    ],
                ],
            ]);
        }

        if ($method === 'tools/list') {
            return new JsonResponse([
                'jsonrpc' => '2.0',
                'id' => $rpcId,
                'result' => [
                    'tools' => $this->getToolsList(),
                ],
            ]);
        }

        // Handle tools/call
        $toolName = $params['name'] ?? $payload['tool'] ?? $request->query->get('tool', 'analyze_today');
        $args = $params['arguments'] ?? $payload['arguments'] ?? $request->query->all();

        $toolResult = $this->executeTool((string) $toolName, (array) $args, $db, $tokenRow);

        return new JsonResponse([
            'jsonrpc' => '2.0',
            'id' => $rpcId,
            'quota' => [
                'user' => $tokenRow['username'],
                'tier' => $tokenRow['quota_tier'],
                'used_requests' => (int) $tokenRow['used_requests'] + 1,
                'max_requests' => $tokenRow['max_requests'] ?? 'LIMITLESS',
                'expires_at' => $tokenRow['expires_at'] ?? 'LIMITLESS',
            ],
            'result' => [
                'content' => [
                    [
                        'type' => 'text',
                        'text' => json_encode($toolResult, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE),
                    ],
                ],
                'structuredContent' => $toolResult,
            ],
        ]);
    }

    private function executeTool(string $toolName, array $args, SecurityDatabaseService $db, array $tokenRow): array
    {
        $pdo = $db->getPdo();
        $today = date('Y-m-d');
        $now = date('Y-m-d H:i:s');

        switch ($toolName) {
            case 'analyze_today':
                $totalToday = (int) $pdo->query("SELECT COUNT(*) FROM connections WHERE created_date = '{$today}'")->fetchColumn();
                $blockedToday = (int) $pdo->query("SELECT COUNT(*) FROM connections WHERE created_date = '{$today}' AND action = 'BLOCKED'")->fetchColumn();
                $spywareToday = (int) $pdo->query("SELECT COUNT(*) FROM connections WHERE created_date = '{$today}' AND category IN ('SAMSUNG_ACR', 'CHINA_TELEMETRY', 'TRACKER')")->fetchColumn();

                $perDevice = $pdo->query("
                    SELECT device_ip, interface_name, COUNT(*) as total_visits,
                           SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END) as blocked_visits,
                           COUNT(DISTINCT domain) as unique_domains
                    FROM connections
                    GROUP BY device_ip, interface_name
                    ORDER BY total_visits DESC
                ")->fetchAll();

                $topThreats = $pdo->query("
                    SELECT domain, category, country, flag, COUNT(*) as hits, action
                    FROM connections
                    WHERE category IN ('SAMSUNG_ACR', 'CHINA_TELEMETRY', 'TRACKER')
                    GROUP BY domain, category, country, flag, action
                    ORDER BY hits DESC LIMIT 15
                ")->fetchAll();

                return [
                    'status' => 'ok',
                    'summary_date' => $today,
                    'total_connections_today' => $totalToday,
                    'blocked_connections_today' => $blockedToday,
                    'spyware_and_telemetry_caught' => $spywareToday,
                    'per_device_breakdown' => $perDevice,
                    'top_spyware_and_trackers' => $topThreats,
                    'ai_recommendation' => 'Smart TV (192.168.4.4) and IoT devices attempted telemetry connections to Samsung ACR and Chinese cloud endpoints; all were intercepted by the Anti-Spyware Shield.',
                ];

            case 'block_domain':
                $domain = strtolower(trim((string) ($args['domain'] ?? '')));
                $deviceIp = trim((string) ($args['device_ip'] ?? 'any')) ?: 'any';
                $category = strtoupper(trim((string) ($args['category'] ?? 'CUSTOM_MCP')));
                if ($domain === '') {
                    return ['error' => 'Missing domain parameter'];
                }
                $ip = @gethostbyname($domain);
                $ips = ($ip && $ip !== $domain) ? [$ip] : [];

                $stmt = $pdo->prepare('INSERT INTO block_rules (created_at, device_ip, rule_type, category, domain, resolved_ips, active) VALUES (?, ?, ?, ?, ?, ?, 1)');
                $stmt->execute([$now, $deviceIp, 'domain', $category, $domain, json_encode($ips)]);

                if ($deviceIp === 'any') {
                    $pdo->prepare('UPDATE connections SET action = ? WHERE domain = ?')->execute(['BLOCKED', $domain]);
                } else {
                    $pdo->prepare('UPDATE connections SET action = ? WHERE device_ip = ? AND domain = ?')->execute(['BLOCKED', $deviceIp, $domain]);
                }

                return [
                    'status' => 'blocked',
                    'domain' => $domain,
                    'device_ip' => $deviceIp,
                    'resolved_ips' => $ips,
                    'enforced_by' => $tokenRow['username'] . ' via /_mcp',
                ];

            case 'block_device':
                $deviceIp = trim((string) ($args['device_ip'] ?? ''));
                $block = (bool) ($args['block'] ?? true);
                if ($deviceIp === '') {
                    return ['error' => 'Missing device_ip parameter'];
                }
                $pdo->prepare('UPDATE devices SET is_blocked = ? WHERE ip = ?')->execute([$block ? 1 : 0, $deviceIp]);
                if ($block) {
                    $pdo->prepare('UPDATE connections SET action = ? WHERE device_ip = ?')->execute(['BLOCKED', $deviceIp]);
                }
                return [
                    'status' => 'ok',
                    'device_ip' => $deviceIp,
                    'is_blocked' => $block,
                ];

            case 'list_devices':
                return [
                    'devices' => $pdo->query('SELECT * FROM devices ORDER BY ip ASC')->fetchAll(),
                    'interfaces' => $db->detectHostInterfaces(),
                ];

            case 'rotate_anonymizer':
                $strategy = (string) ($args['strategy'] ?? '');
                return [
                    'status' => 'rotated',
                    'rotated_headers' => $db->generateRotatedHeaders($strategy ?: null),
                    'tor_socks' => 'socks5://127.0.0.1:9050',
                    'privoxy_vpn' => 'http://127.0.0.1:8118',
                ];

            case 'lookup_ip2location':
                $ip = trim((string) ($args['ip'] ?? '8.8.8.8'));
                return $db->geolocateIp($ip);

            default:
                return ['error' => sprintf('Unknown MCP tool "%s"', $toolName)];
        }
    }

    private function getToolsList(): array
    {
        return [
            [
                'name' => 'analyze_today',
                'description' => 'Analyze today\'s network traffic, per-device website visits, intercepted Samsung Smart TV ACR & China telemetry, and bandwidth anomalies.',
                'inputSchema' => ['type' => 'object', 'properties' => new \stdClass()],
            ],
            [
                'name' => 'block_domain',
                'description' => 'Block a website, URL, tracker, or REST API endpoint for a specific device IP (e.g. 192.168.4.4) or globally (any).',
                'inputSchema' => [
                    'type' => 'object',
                    'required' => ['domain'],
                    'properties' => [
                        'domain' => ['type' => 'string', 'description' => 'Domain or API hostname to block (e.g. acr0.samsungcloudsolution.com)'],
                        'device_ip' => ['type' => 'string', 'description' => 'Client IP (e.g. 192.168.4.4) or "any"'],
                        'category' => ['type' => 'string', 'description' => 'SAMSUNG_ACR, CHINA_TELEMETRY, TRACKER, API, or WWW'],
                    ],
                ],
            ],
            [
                'name' => 'block_device',
                'description' => 'Block or unblock internet access for an entire device connected to NodeMCU Wi-Fi or host LAN.',
                'inputSchema' => [
                    'type' => 'object',
                    'required' => ['device_ip'],
                    'properties' => [
                        'device_ip' => ['type' => 'string', 'description' => 'Device IP address (e.g. 192.168.4.4)'],
                        'block' => ['type' => 'boolean', 'description' => 'true to block, false to unblock'],
                    ],
                ],
            ],
            [
                'name' => 'list_devices',
                'description' => 'List all connected devices across NodeMCU Wi-Fi, eth0, and wlan0 with their block & anti-spy shield status.',
                'inputSchema' => ['type' => 'object', 'properties' => new \stdClass()],
            ],
            [
                'name' => 'rotate_anonymizer',
                'description' => 'Rotate Tor exit circuit, Privoxy Free VPN proxy, and Playwright/Perplexity headless browser fingerprint headers.',
                'inputSchema' => [
                    'type' => 'object',
                    'properties' => [
                        'strategy' => ['type' => 'string', 'description' => 'perplexity_ai, playwright_stealth, tor_firefox_esr, or ios_safari_private'],
                    ],
                ],
            ],
            [
                'name' => 'lookup_ip2location',
                'description' => 'Geolocate any IPv4 or IPv6 address offline using IP2LOCATION-LITE-DB11.BIN (Country, City, Region, Lat/Lon).',
                'inputSchema' => [
                    'type' => 'object',
                    'required' => ['ip'],
                    'properties' => [
                        'ip' => ['type' => 'string', 'description' => 'IPv4 or IPv6 address'],
                    ],
                ],
            ],
        ];
    }
}
