<?php
require_once __DIR__ . '/../models/User.php';

class AuthController
{
    private $userModel;

    public function __construct()
    {
        $database = new Database();
        $db = $database->connect();
        $this->userModel = new User($db);
    }

    // POST /api/register
    public function register()
    {
        $data = json_decode(file_get_contents("php://input"));

        if (!isset($data->name) || !isset($data->email) || !isset($data->password) || !isset($data->phone)) {
            Response::send(false, "Please provide name, email, password, and phone", [], 400);
            return;
        }

        // Standard validation (Email, Password, Phone)
        if (!Validator::email($data->email)) {
            Response::send(false, "Invalid email format", [], 400);
            return;
        }

        if (!Validator::password($data->password)) {
            Response::send(false, "Weak password", [], 400);
            return;
        }

        if (!Validator::phone($data->phone)) {
            Response::send(false, "Invalid phone", [], 400);
            return;
        }

        if ($this->userModel->emailExists($data->email)) {
            Response::send(false, "Email already exists", [], 409);
            return;
        }

        $hashed_password = password_hash($data->password, PASSWORD_DEFAULT);

        if ($this->userModel->create($data->name, $data->email, $hashed_password, $data->phone)) {
            Response::send(true, "User registered successfully", [], 201);
        } else {
            Response::send(false, "User registration failed", [], 500);
        }
    }

    // POST /api/login
    public function login()
    {
        $data = json_decode(file_get_contents("php://input"));

        if (!isset($data->email) || !isset($data->password)) {
            Response::send(false, "Please provide credentials", [], 400);
            return;
        }

        $user = $this->userModel->getUserByEmail($data->email);

        if (!$user || !password_verify($data->password, $user['password'])) {
            Response::send(false, "Invalid credentials", [], 401);
            return;
        }

        // POLICY: Enforce single session by deleting old tokens for this user
        $this->userModel->deleteSessionByUserId($user['id']);

        // Security: Reset baseline (Risk = 0) upon fresh password login
        $csrfToken = CSRF::generate();

        $this->userModel->updateLoginStats($user['id']);

        // Access Token: Short-lived for speed
        $jwtExpiry = time() + (int) ($_ENV['JWT_ACCESS_LIFETIME'] ?? 30);
        $accessToken = JWT::encode([
            'user_id' => $user['id'],
            'email' => $user['email'],
            'iat' => time(),
        ], $_ENV['JWT_SECRET']);

        // Refresh Token: Long-lived, stored as a hash in DB
        $refreshData = RefreshToken::generate();

        $currentIp = $_SERVER['REMOTE_ADDR'];
        $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';

        // Capture IP/UA to establish the security baseline
        $this->userModel->storeRefreshToken(
            $user['id'],
            $refreshData['token'],
            $refreshData['expiry'],
            $userAgent,
            $currentIp,
            0

        );

        $cookieLifetime = (int) $_ENV['REFRESH_TOKEN_LIFETIME'] ?? 600;

        // 4. Set Refresh Token in HttpOnly Cookie (XSS Protection)
        setcookie(
            'refresh_token',
            $refreshData['token'],
            time() + $cookieLifetime,
            '/',
            '',
            false,
            true
        );

        // 5. Return Tokens and CSRF to Frontend
        Response::send(true, "Login successful", [
            'access_token' => $accessToken,
            'csrf_token' => $csrfToken,
            'access_token_expires_at' => date('Y-m-d H:i:s', $jwtExpiry),
            'session_expires_at' => $refreshData['expiry'],
            'user' => [
                'id' => $user['id'],
                'name' => $user['name'],
                'email' => $user['email'],
                'phone' => $user['phone']
            ]
        ]);
    }

    // POST /api/refresh
    public function refresh()
    {

        // 1. Get Refresh Token from Secure Cookie
        $incomingToken = $_COOKIE['refresh_token'] ?? null;
        if (!$incomingToken) {
            Response::send(false, "No refresh token found. Please login again.", [], 401);
            return;
        }

        // 2. Extract Identity from Authorization Header
        $headers = getallheaders();
        $authHeader = $headers['Authorization'] ?? $headers['authorization'] ?? null;
        $expiredToken = null;

        if ($authHeader && preg_match('/Bearer\s(\S+)/', $authHeader, $matches)) {
            $expiredToken = $matches[1];
        }

        if (!$expiredToken) {
            Response::send(false, "Access Token required for verification.", [], 401);
            return;
        }

        $parts = explode('.', $expiredToken);
        if (count($parts) !== 3) {
            Response::send(false, "Invalid Access Token format.", [], 401);
            return;
        }

        $payloadJson = base64_decode(str_replace(['-', '_'], ['+', '/'], $parts[1]));
        $expiredPayload = json_decode($payloadJson, true);
        $expiredUserId = $expiredPayload['user_id'] ?? null;

        // 3. Database Validation (Cross-check UserID + Cookie Hash)
        $tokenRow = $this->userModel->verifyRefreshToken($expiredUserId, $incomingToken);

        switch ($tokenRow) {
            case "NO_DATA_FOUND":
                setcookie('refresh_token', '', time() - 3600, '/');
                Response::send(false, "Unauthorized: No session found. Please login again.", [], 401);
                exit;

            case "IDENTITY_MISMATCH":
                Response::send(false, "Unauthorized: Identity Mismatch detected.", [], 403);
                exit;

            case "EXPIRED":
                setcookie('refresh_token', '', time() - 3600, '/');
                Response::send(false, "Unauthorized: Session Expired. Please login again.", [], 401);
                exit;

            default:
                break;
        }

        // --- SECURITY & RISK ANALYSIS ---
        $analyzer = new SecurityAnalyzer($this->userModel);

        $riskResult = $analyzer->assessRisk(
            $expiredUserId,
            $tokenRow['id'],
            $tokenRow['ip_address'],
            $tokenRow['user_agent'],
            (int) $tokenRow['risk_score']
        );

        if ($riskResult['action'] === 'BLOCK') {
            // Kill Session immediately
            $this->userModel->deleteSessionByUserId($expiredUserId);
            setcookie('refresh_token', '', time() - 3600, '/');
            if (session_status() === PHP_SESSION_NONE)
                session_start();
            session_destroy();

            Response::send(false, "Security Alert: Suspicious activity detected (Risk too high). Please login again.", [], 403);
            return;
        }

        // 4. Token Rotation: Delete old token and issue new ones
        $this->userModel->deleteRefreshTokenById($tokenRow['id']);

        $user = $this->userModel->getUserById($tokenRow['user_id']);

        $jwtExpiry = time() + (int) ($_ENV['JWT_ACCESS_LIFETIME'] ?? 30);
        $newAccessToken = JWT::encode([
            'user_id' => $user['id'],
            'email' => $user['email'],
            'iat' => time(),
            'exp' => $jwtExpiry
        ], $_ENV['JWT_SECRET']);

        $newRefreshData = RefreshToken::generate();

        $currentIp = $_SERVER['REMOTE_ADDR'];
        $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';

        // 5. Update Secure Cookie
        setcookie(
            'refresh_token',
            $newRefreshData['token'],
            time() + (int) ($_ENV['REFRESH_TOKEN_LIFETIME'] ?? 600),
            '/',
            '',
            false,
            true
        );

        // 6. Store new hash in DB
        $this->userModel->storeRefreshToken(
            $user['id'],
            $newRefreshData['token'],
            $newRefreshData['expiry'],
            $userAgent,
            $currentIp,
            $riskResult['new_score']
        );

        Response::send(true, "Token refreshed successfully", [
            'access_token' => $newAccessToken,
            'access_token_expires_at' => date('Y-m-d H:i:s', $jwtExpiry),
            'session_expires_at' => $newRefreshData['expiry'],
            'security_status' => [
                'risk_score' => $riskResult['new_score'],
                'risk_reason' => $riskResult['reason']
            ]
        ]);
    }

    // GET /api/user/status
    public function status()
    {
        // Verify CSRF and JWT before processing
        AuthMiddleware::handle();

        if (!isset($_REQUEST['user'])) {
            Response::send(false, "Unauthorized", [], 401);
            return;
        }

        $userId = $_REQUEST['user']['user_id'];

        $user = $this->userModel->getUserById($userId);
        $tokenInfo = $this->userModel->getTokenByUserId($userId);

        if (!$tokenInfo) {
            Response::send(false, "No active session found.", [], 401);
            return;
        }

        // Calculate Remaining Session Time
        $expiryDate = new DateTime($tokenInfo['expires_at']);
        $now = new DateTime();
        $timeLeft = ($now > $expiryDate) ? "Expired" : $now->diff($expiryDate)->format('%a days, %h hours, %i minutes, %s seconds');

        Response::send(true, "User Status", [
            "status" => "Active",
            "username" => $user['name'],
            "email" => $user['email'],
            "security_context" => [
                "current_ip" => $tokenInfo['ip_address'],
                "user_agent" => $tokenInfo['user_agent'],
                "risk_score" => (int)$tokenInfo['risk_score'],
                "session_time_left" => $timeLeft
            ]
        ]);
    }

    // POST /api/logout
    public function logout()
    {
        // 1. Verify Token & Get ID
        AuthMiddleware::handle();

        $userId = $_REQUEST['user']['user_id'] ?? null;

        if (!$userId) {
            Response::send(false, "Error: User ID missing from token", [], 400);
            return;
        }

        // 2. DELETE FROM DB (Now checks if row actually existed)
        $dbDeleted = $this->userModel->deleteSessionByUserId($userId);

        // 3. DESTROY SESSION & KILL COOKIE
        if (session_status() === PHP_SESSION_NONE) {
            session_start();
        }
        session_unset();
        session_destroy();

        // 4. KILL BOTH COOKIES (Refresh Token + Session ID)
        setcookie('refresh_token', '', time() - 3600, '/', '', false, true);

        // Remove the PHPSESSID from the browser
        if (isset($_COOKIE[session_name()])) {
            setcookie(session_name(), '', time() - 3600, '/');
        }

        // 5. Response
        if ($dbDeleted) {
            Response::send(true, "Logged out successfully (Clean)");
        } else {
            Response::send(true, "Logged out (Session cleared, but DB row was already gone)", ["debug_user_id" => $userId]);
        }
    }

}
?>