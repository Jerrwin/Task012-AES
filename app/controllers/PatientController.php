<?php
require_once __DIR__ . '/../models/Patient.php';

class PatientController
{
    private $patientModel;
    private $allowedGenders = ['Male', 'Female', 'Other'];

    public function __construct()
    {
        AuthMiddleware::handle();

        $database = new Database();
        $db = $database->connect();
        $this->patientModel = new Patient($db);
    }

    // GET /api/patients
    public function index()
    {
        $patients = $this->patientModel->getAll();
        Response::send(true, "Patients fetched successfully", $patients);
    }

    // GET /api/patients/{id}
    public function show($id)
    {
        $patient = $this->patientModel->getById($id);

        if (!$patient) {
            Response::send(false, "Patient not found", [], 404);
            return;
        }
        Response::send(true, "Patient fetched successfully", $patient);
    }

    // POST /api/patients
    public function store()
    {
        $data = json_decode(file_get_contents("php://input"), true);

        // 1. Required Checks
        if (!isset($data['name'], $data['age'], $data['email'], $data['gender'], $data['phone'], $data['address'], $data['diagnosis'])) {
            Response::send(false, "All fields (Name, Age, Email, Gender, Phone, Address, Diagnosis) are required", [], 400);
            return;
        }

        // 2. Format Validation
        // FIX: Use array syntax $data['email'], NOT $data->email
        if (!Validator::email($data['email'])) {
            Response::send(false, "Invalid email format", [], 400);
            return;
        }

        if (!Validator::phone($data['phone'])) {
            Response::send(false, "Phone number must be exactly 10 digits", [], 400);
            return;
        }

        if (!is_numeric($data['age']) || $data['age'] < 0 || $data['age'] > 120) {
            Response::send(false, "Invalid age provided", [], 400);
            return;
        }

        if (!in_array($data['gender'], $this->allowedGenders)) {
            Response::send(false, "Gender must be 'Male', 'Female', or 'Other'", [], 400);
            return;
        }

        // 3. Duplicate Checks
        if ($this->patientModel->emailExists($data['email'])) {
            Response::send(false, "Email is already registered", [], 409);
            return;
        }

        if ($this->patientModel->phoneExists($data['phone'])) {
            Response::send(false, "Phone number is already registered", [], 409);
            return;
        }

        // 4. Create
        $newId = $this->patientModel->create($data);

        if ($newId) {
            $data['id'] = $newId;
            Response::send(true, "Patient created successfully", $data, 201);
        } else {
            Response::send(false, "Failed to create patient", [], 500);
        }
    }

    // PATCH /api/patients/{id}
    public function patch($id)
    {

        // Check if patient exists first
        $existing = $this->patientModel->getById($id);
        if (!$existing) {
            Response::send(false, "Patient not found", [], 404);
            return;
        }

        $data = json_decode(file_get_contents("php://input"), true);

        if (empty($data)) {
            Response::send(false, "No data provided for update", [], 400);
            return;
        }

        // Validate Phone (Format + Unique)
        if (isset($data['phone'])) {
            if (!Validator::phone($data['phone'])) {
                Response::send(false, "Invalid phone number format", [], 400);
                return;
            }
            if ($this->patientModel->phoneExists($data['phone'], $id)) {
                Response::send(false, "Phone number is already registered to another patient", [], 409);
                return;
            }
        }

        // Validate Email (Format + Unique)
        if (isset($data['email'])) {
            if (!Validator::email($data['email'])) {
                Response::send(false, "Invalid email format", [], 400);
                return;
            }
            if ($this->patientModel->emailExists($data['email'], $id)) {
                Response::send(false, "Email is already registered to another patient", [], 409);
                return;
            }
        }

        if (isset($data['age']) && (!is_numeric($data['age']) || $data['age'] < 0 || $data['age'] > 120)) {
            Response::send(false, "Invalid age provided", [], 400);
            return;
        }

        if (isset($data['gender']) && !in_array($data['gender'], $this->allowedGenders)) {
            Response::send(false, "Gender must be Male, Female, or Other", [], 400);
            return;
        }

        if ($this->patientModel->patch($id, $data)) {
            Response::send(true, "Patient updated successfully");
        } else {
            Response::send(false, "Update failed or no changes made", [], 500);
        }
    }

    // PUT /api/patients/{id} (Full Update)
    public function update($id)
    {

        // Check if patient exists first
        $existing = $this->patientModel->getById($id);
        if (!$existing) {
            Response::send(false, "Patient not found", [], 404);
            return;
        }

        $data = json_decode(file_get_contents("php://input"), true);

        if (empty($data)) {
            Response::send(false, "No data provided to update", [], 400);
            return;
        }

        if (!isset($data['name'], $data['age'], $data['email'], $data['gender'], $data['phone'], $data['address'], $data['diagnosis'])) {
            Response::send(false, "All fields are required for full update", [], 400);
            return;
        }

        // Format Validation
        if (!Validator::email($data['email'])) {
            Response::send(false, "Invalid email format", [], 400);
            return;
        }

        if (!Validator::phone($data['phone'])) {
            Response::send(false, "Phone number must be exactly 10 digits", [], 400);
            return;
        }

        if (!is_numeric($data['age']) || $data['age'] < 0 || $data['age'] > 120) {
            Response::send(false, "Invalid age provided", [], 400);
            return;
        }

        if (!in_array($data['gender'], $this->allowedGenders)) {
            Response::send(false, "Gender must be 'Male', 'Female', or 'Other'", [], 400);
            return;
        }

        // Duplicate Checks (CRITICAL FIXES HERE)
        // 1. Check Email Duplicates
        if ($this->patientModel->emailExists($data['email'], $id)) {
            Response::send(false, "Email is already registered to another patient", [], 409);
            return;
        }

        // 2. Check Phone Duplicates
        if ($this->patientModel->phoneExists($data['phone'], $id)) {
            Response::send(false, "Phone number is already registered to another patient", [], 409);
            return;
        }

        if ($this->patientModel->update($id, $data)) {
            Response::send(true, "Patient updated successfully", $data);
        } else {
            Response::send(false, "Failed to update patient", [], 500);
        }
    }

    // DELETE /api/patients/{id}
    public function delete($id) // Check your Router method name! (destroy vs delete)
    {

        // Check if patient exists first
        $existing = $this->patientModel->getById($id);
        if (!$existing) {
            Response::send(false, "Patient not found", [], 404);
            return;
        }

        if ($this->patientModel->delete($id)) {
            Response::send(true, "Patient deleted successfully", []);
        } else {
            Response::send(false, "Failed to delete patient", [], 500);
        }
    }
}
?>