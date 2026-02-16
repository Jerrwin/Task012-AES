<?php

// 1. Load Configuration (Errors + .env)
require_once __DIR__ . '/../config/config.php';

// 2. Load Core Files
require_once __DIR__ . '/../app/core/Database.php';
require_once __DIR__ . '/../app/core/Router.php';
require_once __DIR__ . '/../app/middleware/JsonMiddleware.php';
require_once __DIR__ . '/../app/middleware/AuthMiddleware.php';
require_once __DIR__ . '/../app/controllers/AuthController.php';
require_once __DIR__ . '/../app/controllers/PatientController.php';
require_once __DIR__ . '/../app/helpers/Response.php';
require_once __DIR__ . '/../app/helpers/Validator.php';
require_once __DIR__ . '/../app/helpers/CSRF.php';
require_once __DIR__ . '/../app/helpers/JWT.php';
require_once __DIR__ . '/../app/helpers/RefreshToken.php';
require_once __DIR__ . '/../app/helpers/Response.php';
require_once __DIR__ . '/../app/helpers/AES.php';
require_once __DIR__ . '/../app/helpers/BlindIndex.php';
require_once __DIR__ . '/../app/helpers/SecurityAnalyzer.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// 3. Run App
JsonMiddleware::handle();
$router = new Router();

// --- Define Routes Here ---
// Authentication Routes
$router->post('/api/register', 'AuthController', 'register');
$router->post('/api/login', 'AuthController', 'login');
$router->add('POST', '/api/logout', 'AuthController', 'logout');

// The Refresh Route
$router->post('/api/refresh', 'AuthController', 'refresh');

// Check Login Status
$router->get('/api/user/status', 'AuthController', 'status');

// Patient Routes
$router->get('/api/patients', 'PatientController', 'index');
$router->get('/api/patients/{id}', 'PatientController', 'show');
$router->post('/api/patients', 'PatientController', 'store');
$router->patch('/api/patients/{id}', 'PatientController', 'patch');
$router->put('/api/patients/{id}', 'PatientController', 'update');
$router->delete('/api/patients/{id}', 'PatientController', 'delete');

$router->dispatch($_SERVER['REQUEST_URI'], $_SERVER['REQUEST_METHOD']);
?>