<?php
namespace App\Security;

use PDO;

class AuthAndRouter
{
    private string $stateFile;
    private array $state;
    private PDO $pdo;

    private int $maxAttempts = 3;
    private int $lockSeconds = 60;

    public function __construct(string $stateFile)
    {
        $this->stateFile = $stateFile;
        $this->state = is_file($stateFile)
            ? (json_decode((string)file_get_contents($stateFile), true) ?: [])
            : [];

        $dbPath = dirname($stateFile) . '/demo_users.sqlite';
        $this->pdo = new PDO('sqlite:' . $dbPath);
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, login TEXT, email TEXT, password TEXT, role_user_id INTEGER)');
        $count = (int)$this->pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        if ($count === 0) {
            $this->pdo->exec("INSERT INTO users (login, email, password, role_user_id) VALUES ('admin', 'admin@example.local', 'tajne123', 1)");
            $this->pdo->exec("INSERT INTO users (login, email, password, role_user_id) VALUES ('jan.kowalski', 'jan@example.local', 'haslo123', 2)");
        }
    }

    private function saveState(): void
    {
        file_put_contents($this->stateFile, json_encode($this->state, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE), LOCK_EX);
    }

    public function isHttps(array $server): bool
    {
        if (!empty($server['HTTPS']) && strtolower((string)$server['HTTPS']) !== 'off') {
            return true;
        }
        if (($server['SERVER_PORT'] ?? '') === '443') {
            return true;
        }
        if (strtolower((string)($server['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https') {
            return true;
        }
        return false;
    }

    public function sanitizeLogin(string $raw): string
    {
        return (string)preg_replace('/[^a-zA-Z0-9._@-]/', '', $raw);
    }

    public function sanitizeDigitsOnly(string $raw): string
    {
        return (string)preg_replace('/[^0-9]/', '', $raw);
    }

    public function isLocked(string $login): ?int
    {
        $entry = $this->state['locks'][$login] ?? null;
        if (!$entry) {
            return null;
        }
        $now = time();
        if ($now < ($entry['locked_until'] ?? 0)) {
            return (int)$entry['locked_until'] - $now;
        }
        return null;
    }

    public function recordFailedAttempt(string $login): array
    {
        $now = time();
        $entry = $this->state['locks'][$login] ?? ['attempts' => 0, 'locked_until' => 0];
        if ($now >= ($entry['locked_until'] ?? 0) && ($entry['attempts'] ?? 0) >= $this->maxAttempts) {
            $entry['attempts'] = 0;
        }
        $entry['attempts'] = (int)($entry['attempts'] ?? 0) + 1;
        if ($entry['attempts'] >= $this->maxAttempts) {
            $entry['locked_until'] = $now + $this->lockSeconds;
        }
        $this->state['locks'][$login] = $entry;
        $this->saveState();
        return $entry;
    }

    public function resetAttempts(string $login): void
    {
        unset($this->state['locks'][$login]);
        $this->saveState();
    }

    public function verifyCredentialsSafe(string $loginOrEmail, string $password): ?array
    {
        $stmt = $this->pdo->prepare('SELECT id, login, email, role_user_id FROM users WHERE (login = :id OR email = :id) AND password = :pass LIMIT 1');
        $stmt->execute([
            ':id'   => $loginOrEmail,
            ':pass' => $password,
        ]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    public function issueTwoFactorToken(string $login, string $email): string
    {
        $token = (string)random_int(100000, 999999);
        $this->state['2fa'][$login] = [
            'token'      => $token,
            'email'      => $email,
            'expires_at' => time() + 300,
        ];
        $this->saveState();

        $mailLog = dirname($this->stateFile) . '/mail_2fa.log';
        $msg = sprintf("[%s] DO: %s | LOGIN: %s | TOKEN 2FA: %s\n", date('Y-m-d H:i:s'), $email, $login, $token);
        file_put_contents($mailLog, $msg, FILE_APPEND | LOCK_EX);

        return $token;
    }

    public function verifyTwoFactorToken(string $login, string $token): bool
    {
        $entry = $this->state['2fa'][$login] ?? null;
        if (!$entry) {
            return false;
        }
        if (time() > ($entry['expires_at'] ?? 0)) {
            return false;
        }
        $ok = hash_equals((string)$entry['token'], trim($token));
        if ($ok) {
            unset($this->state['2fa'][$login]);
            $this->saveState();
        }
        return $ok;
    }

    public function routeService(array $queryParams, int $activeUserId, ACL $acl, Sensor $sensor): array
    {
        $availableServices = [
            'system_log'   => ['enabled' => true,  'title' => 'Dziennik zdarzeń systemu'],
            'users_manage' => ['enabled' => true,  'title' => 'Zarządzanie użytkownikami'],
            'reports'      => ['enabled' => true,  'title' => 'Raporty systemowe'],
            'legacy_mod'   => ['enabled' => false, 'title' => 'Moduł wyłączony (legacy)'],
        ];

        $rawService = (string)($queryParams['service'] ?? 'reports');
        $rawCategory = (string)($queryParams['category'] ?? '');
        $rawCode = (string)($queryParams['code'] ?? '');

        $service = preg_replace('/[^a-z0-9_]/', '', strtolower($rawService));
        $category = preg_replace('/[^a-zA-Z0-9_-]/', '', $rawCategory);
        $codeDigits = $this->sanitizeDigitsOnly($rawCode);

        if (!isset($availableServices[$service]) || !$availableServices[$service]['enabled']) {
            $sensor->logUnauthorized($activeUserId, $service, 'Usługa nieaktywna lub nieistniejąca');
            return [
                'allowed'  => false,
                'status'   => 'Usługa nie jest aktywna w systemie lub nie istnieje.',
                'service'  => $service,
                'category' => $category,
                'code'     => $codeDigits,
            ];
        }

        if (!$acl->check($activeUserId, $service)) {
            $acl->report($activeUserId, $service);
            return [
                'allowed'  => false,
                'status'   => 'Odmowa dostępu! Zalogowany użytkownik (ID ' . $activeUserId . ') nie ma uprawnień do usługi "' . $service . '". Zdarzenie zapisano przez klasę Sensor.',
                'service'  => $service,
                'category' => $category,
                'code'     => $codeDigits,
            ];
        }

        return [
            'allowed'  => true,
            'status'   => 'Dostęp przyznany do usługi: ' . $availableServices[$service]['title'] . ' (' . $service . ').',
            'service'  => $service,
            'category' => $category,
            'code'     => $codeDigits,
        ];
    }
}
