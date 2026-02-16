<?php
class User
{
    private $conn;
    private $table = 'users';

    public function __construct($db)
    {
        $this->conn = $db;
    }

    // 1. Create User (Register)
    public function create($name, $email, $password, $phone)
    {
        // --- A. Encryption & Hashing ---

        $cleanName = strip_tags($name);
        $cleanEmail = strip_tags($email);
        $cleanPhone = strip_tags($phone);

        // Encrypt (AES) - For Storage
        $nameEncrypted = AES::encrypt($cleanName);
        $emailEncrypted = AES::encrypt($cleanEmail);
        $phoneEncrypted = AES::encrypt($cleanPhone);

        // Hash (HMAC) - For Searching
        $emailHash = BlindIndex::generate($cleanEmail);
        $phoneHash = BlindIndex::generate($cleanPhone);

        // --- B. Database Insert (MySQLi Style) ---

        $query = "INSERT INTO " . $this->table . " 
                  (name, email, email_hash, phone, phone_hash, password) 
                  VALUES 
                  (?, ?, ?, ?, ?, ?)";

        $stmt = $this->conn->prepare($query);

        // "ssssss" means: String, String, String, String, String, String
        $stmt->bind_param(
            "ssssss",
            $nameEncrypted,
            $emailEncrypted,
            $emailHash,
            $phoneEncrypted,
            $phoneHash,
            $password // Already hashed by bcrypt
        );

        return $stmt->execute();
    }

    // 2. Check Email Availability
    public function emailExists($email)
    {

        // Generate the hash to look up
        $hash = BlindIndex::generate($email);

        $query = "SELECT id FROM " . $this->table . " WHERE email_hash = ? LIMIT 1";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("s", $hash);
        $stmt->execute();
        $stmt->store_result();
        return $stmt->num_rows > 0;
    }

    // 3. Get User by Email (Login)
    public function getUserByEmail($email)
    {
        // Login lookup must use the Hash
        $hash = BlindIndex::generate($email);

        // We fetch everything (*) so we get the encrypted phone/name too
        $query = "SELECT * FROM " . $this->table . " WHERE email_hash = ? LIMIT 1";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("s", $hash);

        if ($stmt->execute()) {
            $user = $stmt->get_result()->fetch_assoc();

            // --- DECRYPTION STEP ---
            if ($user) {
                // Decrypt the fields so the Controller sees plain text
                $user['name'] = AES::decrypt($user['name']);
                $user['email'] = AES::decrypt($user['email']);

                if (!empty($user['phone'])) {
                    $user['phone'] = AES::decrypt($user['phone']);
                }
            }
            return $user;
        }
        return null;
    }

    // 4. Get User by ID (Profile/Status)
    public function getUserById($id)
    {
        $query = "SELECT * FROM " . $this->table . " WHERE id = ? LIMIT 1";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $id);

        if ($stmt->execute()) {
            $user = $stmt->get_result()->fetch_assoc();

            // --- DECRYPTION STEP ---
            if ($user) {
                $user['name'] = AES::decrypt($user['name']);
                $user['email'] = AES::decrypt($user['email']);

                if (!empty($user['phone'])) {
                    $user['phone'] = AES::decrypt($user['phone']);
                }
            }
            return $user;
        }
        return null;
    }

    // REFRESH TOKEN MANAGEMENT

    // 5. Hash & Store Token (Upsert: Update if exists, Insert if new)
    public function storeRefreshToken($userId, $rawToken, $expiry, $userAgent, $ip, $riskScore = 0)
    {
        $tokenHash = password_hash($rawToken, PASSWORD_DEFAULT);

        $query = "INSERT INTO refresh_tokens (user_id, token_hash, expires_at, user_agent, ip_address, risk_score) 
                  VALUES (?, ?, ?, ?, ?, ?)
                  ON DUPLICATE KEY UPDATE 
                  token_hash = VALUES(token_hash), 
                  expires_at = VALUES(expires_at), 
                  user_agent = VALUES(user_agent),
                  ip_address = VALUES(ip_address), 
                  risk_score = VALUES(risk_score)";

        $stmt = $this->conn->prepare($query);
        // "issssi" = int, string, string, string, string, int
        $stmt->bind_param("issssi", $userId, $tokenHash, $expiry, $userAgent, $ip, $riskScore);

        return $stmt->execute();
    }

    // 6. Verify refresh token for empty table, expired and Identity mismatch
    public function verifyRefreshToken($userId, $incomingRawToken)
    {
        // 1. Fetch all sessions for this specific user
        $query = "SELECT * FROM refresh_tokens WHERE user_id = ?";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $userId);

        if ($stmt->execute()) {
            $result = $stmt->get_result();

            // Check if the user even has ANY sessions in the DB
            if ($result->num_rows === 0) {
                return "NO_DATA_FOUND"; // User exists, but has no sessions (row was deleted)
            }

            $mismatchOccurred = false;

            while ($row = $result->fetch_assoc()) {
                // 2. Check if the hash matches the incoming cookie
                if (password_verify($incomingRawToken, $row['token_hash'])) {

                    // 3. Match found! Now check for Expiry
                    $current_time = date('Y-m-d H:i:s');
                    if ($row['expires_at'] < $current_time) {
                        return "EXPIRED"; // Found the right session, but it's too old
                    }

                    return $row; // Success: Found, Identity Matches, and Valid
                }

                // If we are here, a session exists but the password_verify failed
                $mismatchOccurred = true;
            }

            // 4. If we looped through everything and didn't find a hash match
            if ($mismatchOccurred) {
                return "IDENTITY_MISMATCH"; // User has sessions, but not this one
            }
        }

        return "NO_DATA_FOUND";
    }

    // 7. Revoke Token (Hash & Delete)
    public function deleteRefreshTokenById($tokenId)
    {
        $query = "DELETE FROM refresh_tokens WHERE id = ?";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $tokenId); // "i" for integer ID

        return $stmt->execute();
    }

    // 8. Update Login Statistics
    public function updateLoginStats($userId)
    {
        $query = "UPDATE " . $this->table . " SET login_count = login_count + 1, last_login_at = NOW() WHERE id = ?";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $userId);
        return $stmt->execute();
    }

    // 9. Get Active Session Info
    public function getTokenByUserId($userId)
    {
        $query = "SELECT user_agent, ip_address, risk_score, expires_at FROM refresh_tokens WHERE user_id = ? LIMIT 1";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $userId);

        if ($stmt->execute()) {
            return $stmt->get_result()->fetch_assoc();
        }
        return null;
    }

    // 10.Logout (Single Session Architecture)
    public function deleteSessionByUserId($userId)
    {
        $query = "DELETE FROM refresh_tokens WHERE user_id = ?";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $userId);

        if ($stmt->execute()) {
            // Return TRUE only if a row was actually deleted
            return $stmt->affected_rows > 0;
        }
        return false;
    }

    // 11. NEW: Increment Risk Score
    public function incrementRiskScore($tokenId, $points)
    {
        $query = "UPDATE refresh_tokens SET risk_score = risk_score + ? WHERE id = ?";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("ii", $points, $tokenId);
        return $stmt->execute();
    }

}
?>