<?php

declare(strict_types=1);

namespace App\Command;

use App\Service\SecurityDatabaseService;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(
    name: 'app:setup:init',
    description: 'Initializes PostgreSQL/SQLite tables, creates Admin user from .env, generates _mcp tokens, and warms O(1) Anti-Spyware cache.'
)]
class SetupInitCommand extends Command
{
    public function __construct(private SecurityDatabaseService $db)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $io->title('NodeMCU & Host Security Center • Initial Setup (Symfony 8.2 / PHP 8.5)');

        $pdo = $this->db->getPdo();
        $driver = $this->db->getDbDriverName();

        $userCount = (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        $trackerCount = (int) $pdo->query('SELECT COUNT(*) FROM global_blocklist')->fetchColumn();
        $tokens = $pdo->query('SELECT username, quota_tier, token_key FROM mcp_tokens ORDER BY id ASC')->fetchAll();

        $io->success(sprintf('Database initialized (%s). Users: %d | Indexed Trackers & Spyware Domains: %d', $driver, $userCount, $trackerCount));

        $rows = [];
        foreach ($tokens as $t) {
            $rows[] = [$t['username'], strtoupper((string) $t['quota_tier']), $t['token_key']];
        }
        $io->table(['User / Label', 'Quota Tier', 'MCP Token (/_mcp)'], $rows);

        return Command::SUCCESS;
    }
}
