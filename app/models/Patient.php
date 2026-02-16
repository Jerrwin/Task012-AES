<?php

class Patient
{
    private $conn;
    private $table = 'patients';

    public function __construct($db)
    {
        $this->conn = $db;
    }

    // 1. Get All Patients
    public function getAll()
    {
        // Order by newest first
        $query = "SELECT * FROM " . $this->table . " ORDER BY created_at DESC";
        $result = $this->conn->query($query);

        $patients = [];

        if ($result) {
            while ($row = $result->fetch_assoc()) {
                // Decrypt each row before sending to controller
                $patients[] = $this->decryptRow($row);
            }
        }

        return $patients;
    }

    // 2. Create Patient
    public function create($data)
    {

        // --- A. Prepare Data (Sanitize) ---
        $cleanName = strip_tags($data['name']);
        $cleanEmail = strip_tags($data['email']);
        $cleanPhone = strip_tags($data['phone']);
        $cleanAddress = strip_tags($data['address']);
        $cleanDiagnosis = strip_tags($data['diagnosis']);

        // --- B. Encrypt Sensitive Fields (AES) ---
        $nameEnc = AES::encrypt($cleanName);
        $emailEnc = AES::encrypt($cleanEmail);
        $phoneEnc = AES::encrypt($cleanPhone);
        $addressEnc = AES::encrypt($cleanAddress);
        $diagnosisEnc = AES::encrypt($cleanDiagnosis);

        // --- C. Hash Searchable Fields (Blind Index) ---
        $emailHash = BlindIndex::generate($cleanEmail);
        $phoneHash = BlindIndex::generate($cleanPhone);

        // --- D. Insert ---
        // Note: 'age' and 'gender' are stored as PLAIN TEXT (not sensitive/searchable by range)
        $query = "INSERT INTO " . $this->table . " 
                  (name, email, email_hash, phone, phone_hash, age, gender, address, diagnosis)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";

        $stmt = $this->conn->prepare($query);

        $stmt->bind_param(
            "sssssisss",
            $nameEnc,
            $emailEnc,
            $emailHash,
            $phoneEnc,
            $phoneHash,
            $data['age'],
            $data['gender'],
            $addressEnc,
            $diagnosisEnc
        );

        if ($stmt->execute()) {
            return $this->conn->insert_id; // Return the new ID
        }
        return false;
    }

    // 3. Get Single Patient by ID (Decrypt)
    public function getById($id)
    {
        $query = "SELECT * FROM " . $this->table . " WHERE id = ? LIMIT 1";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $id);
        $stmt->execute();
        $result = $stmt->get_result();
        $row = $result->fetch_assoc();

        if ($row) {
            return $this->decryptRow($row);
        }
        return null;
    }

    // 4. Update Patient
    public function update($id, $data)
    {
        // We need to re-encrypt everything because we can't update just one part of the ciphertext easily
        // Usually, in a PATCH request, you'd merge old data with new data in the Controller first.
        // Assuming $data contains ALL fields here for simplicity, or we handle partial updates:

        // For now, let's assume a PUT (Full Update) logic or handled in Controller
        // This is a basic example updating core fields

        $nameEnc = AES::encrypt(strip_tags($data['name']));
        $emailEnc = AES::encrypt(strip_tags($data['email']));
        $emailHash = BlindIndex::generate(strip_tags($data['email']));
        $phoneEnc = AES::encrypt(strip_tags($data['phone']));
        $phoneHash = BlindIndex::generate(strip_tags($data['phone']));
        $addressEnc = AES::encrypt(strip_tags($data['address']));
        $diagnosisEnc = AES::encrypt(strip_tags($data['diagnosis']));

        $query = "UPDATE " . $this->table . " 
                  SET name = ?, age = ?, email = ?, email_hash = ?, gender = ?, phone = ?, phone_hash = ?, address = ?, diagnosis = ?
                  WHERE id = ?";

        $stmt = $this->conn->prepare($query);
        $stmt->bind_param(
            "sisssssssi",
            $nameEnc,
            $data['age'],
            $emailEnc,
            $emailHash,
            $data['gender'],
            $phoneEnc,
            $phoneHash,
            $addressEnc,
            $diagnosisEnc,
            $id
        );

        return $stmt->execute();
    }

    // 5. PATCH Update (Secure & Encrypted)
    public function patch($id, $data)
    {
        $fields = [];
        $values = [];
        $types = "";

        foreach ($data as $key => $value) {
            $cleanValue = strip_tags($value);

            switch ($key) {
                // Case 1: Fields that need Encryption AND Hashing (The "Double Update")
                case 'email':
                    $fields[] = "email = ?";
                    $values[] = AES::encrypt($cleanValue);
                    $types .= "s";

                    $fields[] = "email_hash = ?";
                    $values[] = BlindIndex::generate($cleanValue);
                    $types .= "s";
                    break;

                case 'phone':
                    $fields[] = "phone = ?";
                    $values[] = AES::encrypt($cleanValue);
                    $types .= "s";

                    $fields[] = "phone_hash = ?";
                    $values[] = BlindIndex::generate($cleanValue);
                    $types .= "s";
                    break;

                // Case 2: Fields that ONLY need Encryption
                case 'name':
                case 'address':
                case 'diagnosis':
                    $fields[] = "$key = ?";
                    $values[] = AES::encrypt($cleanValue);
                    $types .= "s";
                    break;

                // Case 3: Plain Text Fields
                case 'age':
                    $fields[] = "age = ?";
                    $values[] = (int) $cleanValue;
                    $types .= "i";
                    break;

                case 'gender':
                    $fields[] = "gender = ?";
                    $values[] = $cleanValue;
                    $types .= "s";
                    break;
            }
        }

        // If no valid fields were sent, stop
        if (empty($fields)) {
            return false;
        }

        // Build the Query
        $query = "UPDATE " . $this->table . " SET " . implode(', ', $fields) . " WHERE id = ?";

        // Add the ID to the end of the binding
        $values[] = $id;
        $types .= "i";

        $stmt = $this->conn->prepare($query);

        // Dynamically bind
        $stmt->bind_param($types, ...$values);

        return $stmt->execute();
    }

    // 6. Delete Patient
    public function delete($id)
    {
        $query = "DELETE FROM " . $this->table . " WHERE id = ?";
        $stmt = $this->conn->prepare($query);
        $stmt->bind_param("i", $id);

        if ($stmt->execute()) {
            return true;
        }
        return false;
    }

    // 7. Check if Phone Exists (Using Hash)
    public function phoneExists($phone, $excludeId = null)
    {
        $hash = BlindIndex::generate($phone);

        $query = "SELECT id FROM " . $this->table . " WHERE phone_hash = ?";
        $types = "s";
        $params = [$hash];

        if ($excludeId) {
            $query .= " AND id != ?";
            $types .= "i";
            $params[] = $excludeId;
        }

        $stmt = $this->conn->prepare($query);
        $stmt->bind_param($types, ...$params);
        $stmt->execute();
        $stmt->store_result();

        return $stmt->num_rows > 0;
    }

    // 8. Check if Email Exists (Using Hash)
    public function emailExists($email, $excludeId = null)
    {
        $hash = BlindIndex::generate($email);

        $query = "SELECT id FROM " . $this->table . " WHERE email_hash = ?";
        $types = "s";
        $params = [$hash];

        if ($excludeId) {
            $query .= " AND id != ?";
            $types .= "i";
            $params[] = $excludeId;
        }

        $stmt = $this->conn->prepare($query);
        $stmt->bind_param($types, ...$params);
        $stmt->execute();
        $stmt->store_result();

        return $stmt->num_rows > 0;
    }

    // --- Helper: Decrypt Row ---
    private function decryptRow($row)
    {
        // Decrypt standard text fields
        $row['name'] = AES::decrypt($row['name']);
        $row['phone'] = AES::decrypt($row['phone']);
        $row['address'] = AES::decrypt($row['address']);
        $row['email'] = AES::decrypt($row['email']);
        $row['diagnosis'] = AES::decrypt($row['diagnosis']);

        // REMOVE INTERNAL HASHES for Clean the response
        unset($row['email_hash']);
        unset($row['phone_hash']);

        return $row;
    }
}
?>