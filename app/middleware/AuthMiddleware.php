<?php
class AuthMiddleware
{
    public static function handle()
    {

        $headers = getallheaders();
        $authHeader = $headers['Authorization'] ?? $headers['authorization'] ?? null;
        $providedCsrf = $headers['X-CSRF-TOKEN'] ?? $headers['x-csrf-token'] ?? null;
        $token = null;

        if ($authHeader && preg_match('/Bearer\s(\S+)/', $authHeader, $matches)) {
            $token = $matches[1];
        }

        $storedCsrf = $_SESSION['csrf_token'] ?? null;

        if (!CSRF::verify($providedCsrf)) {
            Response::send(false, "Security Alert: Invalid or missing CSRF token.", [], 403);
            exit;
        }

        // 1. Try Validating Access Token (Success path)
        if ($token) {
            $userData = JWT::validate($token, $_ENV['JWT_SECRET']);
            if ($userData) {
                $_REQUEST['user'] = $userData;
                return;
            }
        }

        // 2. Access Token failed. Check if they even have a session cookie.
        if (!isset($_COOKIE['refresh_token'])) {
            Response::send(false, "Unauthorized: No session found. Please login again.", [], 401);
            exit;
        }

        // 3. Decode User ID from the expired token
        $expiredUserId = null;
        if ($token) {
            $parts = explode('.', $token);
            if (count($parts) === 3) {
                $payloadJson = base64_decode(str_replace(['-', '_'], ['+', '/'], $parts[1]));
                $expiredPayload = json_decode($payloadJson, true);
                $expiredUserId = $expiredPayload['user_id'] ?? null;
            }
        }

        // Must have an ID to verify against the cookie
        if (!$expiredUserId) {
            Response::send(false, "Unauthorized: Please provide your access token.", [], 401);
            exit;
        }

        // 4. Identity & Session Check
        $database = new Database();
        $db = $database->connect();
        $userModel = new User($db);

        $tokenRow = $userModel->verifyRefreshToken($expiredUserId, $_COOKIE['refresh_token']);

        switch ($tokenRow) {
            case "NO_DATA_FOUND":
                setcookie('refresh_token', '', time() - 3600, '/'); // Clean up orphaned cookie
                Response::send(false, "Unauthorized: No session found. Please login again.", [], 401);
                exit;

            case "IDENTITY_MISMATCH":
                // DO NOT delete the cookie (protect the other user)
                Response::send(false, "Unauthorized: Identity Mismatch detected.", [], 403);
                exit;

            case "EXPIRED":
                setcookie('refresh_token', '', time() - 3600, '/');
                Response::send(false, "Unauthorized: Session Expired. Please login again.", [], 401);
                exit;

            default:
                // Success! $tokenRow is the array.
                break;
        }

        // 5. Success Path for Expired Token (Same User)
        Response::send(false, "Unauthorized: Access Token Expired", [], 401);
        exit;
    }
}