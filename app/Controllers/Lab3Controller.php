<?php
namespace App\Controllers;

use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Slim\Views\Twig;
use App\Security\Sensor;
use App\Security\ACL;
use App\Security\AuthAndRouter;

class Lab3Controller
{
    public function index(Request $request, Response $response): Response
    {
        $server = $request->getServerParams();
        $query = $request->getQueryParams();
        $body = (array)$request->getParsedBody();

        $storageDir = __DIR__ . '/../../storage';
        $aclFile = __DIR__ . '/../../config/acl.json';

        $sensor = new Sensor($server);
        $auth = new AuthAndRouter($storageDir . '/auth_state.json');

        $allowHttpTest = ($query['allow_http_test'] ?? '0') === '1';
        $isHttps = $auth->isHttps($server);

        $activeUserId = (int)($query['as_user'] ?? 2);
        $acl = new ACL(
            $aclFile,
            $activeUserId,
            $activeUserId === 1 ? 'admin' : 'jan.kowalski',
            $activeUserId,
            $activeUserId === 1 ? 'administratorzy' : 'uzytkownicy',
            (string)($query['service'] ?? 'reports'),
            'access',
            $sensor
        );

        $authMessage = null;
        $authOk = false;
        $generatedTokenDemo = null;
        $lastLogin = '';
        $lastDigits = '';

        if ($request->getMethod() === 'POST') {
            $rawLogin = (string)($body['login'] ?? '');
            $rawPassword = (string)($body['password'] ?? '');
            $rawToken = (string)($body['token_2fa'] ?? '');
            $rawDigits = (string)($body['only_digits'] ?? '');
            $actionType = (string)($body['action_type'] ?? 'login_step1');

            $lastLogin = $auth->sanitizeLogin($rawLogin);
            $lastDigits = $auth->sanitizeDigitsOnly($rawDigits);

            if (!$isHttps && !$allowHttpTest) {
                $authMessage = 'Błąd bezpieczeństwa: logowanie jest dozwolone wyłącznie przez protokół HTTPS.';
            } else {
                $remainingLock = $auth->isLocked($lastLogin);
                if ($remainingLock !== null) {
                    $authMessage = 'Konto "' . htmlspecialchars($lastLogin) . '" jest zablokowane po zbyt wielu błędnych próbach. Pozostało: ' . $remainingLock . ' s.';
                } elseif ($actionType === 'verify_2fa') {
                    if ($auth->verifyTwoFactorToken($lastLogin, $rawToken)) {
                        $auth->resetAttempts($lastLogin);
                        $authOk = true;
                        $authMessage = 'Logowanie dwuetapowe (2FA) zakończone sukcesem dla użytkownika: ' . htmlspecialchars($lastLogin) . '.';
                    } else {
                        $auth->recordFailedAttempt($lastLogin);
                        $authMessage = 'Nieprawidłowy lub wygasły token 2FA.';
                    }
                } else {
                    $userRow = $auth->verifyCredentialsSafe($lastLogin, $rawPassword);
                    if ($userRow !== null) {
                        $generatedTokenDemo = $auth->issueTwoFactorToken((string)$userRow['login'], (string)$userRow['email']);
                        $authOk = true;
                        $authMessage = 'Dane poprawne (zapytanie parametryzowane PDO odporne na SQLi). Wysłano token 2FA na adres ' . htmlspecialchars((string)$userRow['email']) . '.';
                    } else {
                        $attemptInfo = $auth->recordFailedAttempt($lastLogin);
                        $authMessage = 'Nieprawidłowy login lub hasło (próba #' . $attemptInfo['attempts'] . ').';
                    }
                }
            }
        }

        $routeInfo = $auth->routeService($query, $activeUserId, $acl, $sensor);

        $logFile = $storageDir . '/security_events.log';
        $recentLogs = is_file($logFile) ? (string)file_get_contents($logFile) : 'Brak zarejestrowanych zdarzeń.';

        $view = Twig::fromRequest($request);
        return $view->render($response, 'lab3.twig', [
            'is_https'             => $isHttps,
            'allow_http_test'      => $allowHttpTest,
            'auth_message'         => $authMessage,
            'auth_ok'              => $authOk,
            'generated_token_demo' => $generatedTokenDemo,
            'last_login'           => $lastLogin,
            'last_digits'          => $lastDigits,
            'route_info'           => $routeInfo,
            'acl_who_am_i'         => $acl->whoAmI(),
            'sensor_info'          => [
                'is_local'    => $sensor->isLocal(),
                'ip'          => $sensor->addrIp(true),
                'browser'     => $sensor->browser(),
                'os'          => $sensor->system(),
                'fingerprint' => $sensor->genFingerprint('sha512'),
            ],
            'recent_logs'          => $recentLogs,
        ]);
    }
}
