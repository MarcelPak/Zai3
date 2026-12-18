<?php
namespace App\Security;

use WhichBrowser\Parser;

class Sensor
{
    private Parser $parser;
    private array $server;

    public function __construct(array $server = [])
    {
        $this->server = !empty($server) ? $server : $_SERVER;
        $userAgent = $this->server['HTTP_USER_AGENT'] ?? '';
        $this->parser = new Parser($userAgent);
    }

    public function isLocal(): bool
    {
        $ip = $this->addrIp();
        return in_array($ip, ['127.0.0.1', '::1'], true)
            || str_starts_with($ip, '192.168.')
            || str_starts_with($ip, '10.');
    }

    public function addrIp($getProxy = null): string
    {
        if ($getProxy !== null && !empty($this->server['HTTP_X_FORWARDED_FOR'])) {
            $parts = explode(',', (string)$this->server['HTTP_X_FORWARDED_FOR']);
            return trim($parts[0]);
        }
        return (string)($this->server['REMOTE_ADDR'] ?? '127.0.0.1');
    }

    public function browser(): string
    {
        $name = $this->parser->browser->name ?? 'Nieznana';
        $version = $this->parser->browser->version->value ?? '';
        return trim($name . ' ' . $version);
    }

    public function system(): string
    {
        $osName = $this->parser->os->name ?? 'Nieznany';
        $osVersion = $this->parser->os->version->value ?? '';
        return trim($osName . ' ' . $osVersion);
    }

    public function genFingerprint(string $algo = 'sha512'): string
    {
        $raw = implode('|', [
            $this->addrIp(true),
            $this->browser(),
            $this->system(),
            $this->server['HTTP_ACCEPT_LANGUAGE'] ?? ''
        ]);
        $supported = hash_algos();
        $chosenAlgo = in_array($algo, $supported, true) ? $algo : 'sha512';
        return hash($chosenAlgo, $raw);
    }

    public function logUnauthorized(int $userId, string $serviceName, string $reason = 'Brak uprawnień ACL'): void
    {
        $entry = [
            'timestamp'   => date('Y-m-d H:i:s'),
            'user_id'     => $userId,
            'service'     => $serviceName,
            'reason'      => $reason,
            'is_local'    => $this->isLocal(),
            'ip'          => $this->addrIp(true),
            'browser'     => $this->browser(),
            'os'          => $this->system(),
            'fingerprint' => $this->genFingerprint('sha512'),
        ];

        $logFile = __DIR__ . '/../../storage/security_events.log';
        file_put_contents($logFile, json_encode($entry, JSON_UNESCAPED_UNICODE) . PHP_EOL, FILE_APPEND | LOCK_EX);
    }
}
