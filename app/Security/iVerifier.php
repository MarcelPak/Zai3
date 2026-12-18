<?php
namespace App\Security;

interface iVerifier
{
    public function check(int $userID, string $serviceName): bool;
    public function report(int $userID, string $serviceName);
}
