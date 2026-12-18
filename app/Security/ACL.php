<?php
namespace App\Security;

class ACL implements iVerifier
{
    private int $userId;
    private string $userName;
    private int $groupId;
    private string $groupName;
    private string $serviceName;
    private string $action;

    private string $aclFile;
    private array $aclData;
    private ?Sensor $sensor;

    public function __construct(
        string $aclFile,
        int $userId = 2,
        string $userName = 'jan.kowalski',
        int $groupId = 2,
        string $groupName = 'uzytkownicy',
        string $serviceName = '',
        string $action = 'read',
        ?Sensor $sensor = null
    ) {
        $this->aclFile = $aclFile;
        $this->userId = $userId;
        $this->userName = $userName;
        $this->groupId = $groupId;
        $this->groupName = $groupName;
        $this->serviceName = $serviceName;
        $this->action = $action;
        $this->sensor = $sensor;
        $this->reload();
    }

    public function reload(): void
    {
        if (!is_file($this->aclFile)) {
            $this->aclData = ['users' => [], 'groups' => []];
            return;
        }
        $decoded = json_decode((string)file_get_contents($this->aclFile), true);
        $this->aclData = is_array($decoded) ? $decoded : ['users' => [], 'groups' => []];
    }

    private function save(): void
    {
        file_put_contents(
            $this->aclFile,
            json_encode($this->aclData, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE) . PHP_EOL,
            LOCK_EX
        );
    }

    public function whoAmI(): string
    {
        return sprintf(
            'User: %s (ID: %d), Group: %s (ID: %d), Service: %s, Action: %s',
            $this->userName,
            $this->userId,
            $this->groupName,
            $this->groupId,
            $this->serviceName,
            $this->action
        );
    }

    public function addToGroup($userId, $groupId): bool
    {
        $uid = (string)(int)$userId;
        $gid = (int)$groupId;
        if (!isset($this->aclData['users'][$uid])) {
            return false;
        }
        $this->aclData['users'][$uid]['groupId'] = $gid;
        $groupServices = $this->aclData['groups'][(string)$gid] ?? [];
        $currentServices = $this->aclData['users'][$uid]['services'] ?? [];
        $this->aclData['users'][$uid]['services'] = array_values(array_unique(array_merge($currentServices, $groupServices)));
        $this->save();
        return true;
    }

    public function remFromGroup($userId, $groupId): bool
    {
        $uid = (string)(int)$userId;
        $gid = (int)$groupId;
        if (!isset($this->aclData['users'][$uid])) {
            return false;
        }
        if ((int)($this->aclData['users'][$uid]['groupId'] ?? 0) === $gid) {
            $this->aclData['users'][$uid]['groupId'] = 0;
            $this->aclData['users'][$uid]['groupName'] = 'brak';
        }
        $groupServices = $this->aclData['groups'][(string)$gid] ?? [];
        $currentServices = $this->aclData['users'][$uid]['services'] ?? [];
        $this->aclData['users'][$uid]['services'] = array_values(array_diff($currentServices, $groupServices));
        $this->save();
        return true;
    }

    public function check(int $userID, string $serviceName): bool
    {
        $this->reload();
        $user = $this->aclData['users'][(string)$userID] ?? null;
        if (!$user) {
            return false;
        }
        return in_array($serviceName, $user['services'] ?? [], true);
    }

    public function report(int $userID, string $serviceName)
    {
        if ($this->sensor !== null) {
            $this->sensor->logUnauthorized($userID, $serviceName, 'Odmowa dostępu w ACL');
        }
        return sprintf('Zarejestrowano próbę nieautoryzowanego dostępu: userID=%d, service=%s', $userID, $serviceName);
    }
}
