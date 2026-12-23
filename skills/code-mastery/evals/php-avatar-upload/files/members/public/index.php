<?php

declare(strict_types=1);

use App\Db;
use App\LoginController;
use App\ProfileController;

require dirname(__DIR__) . '/vendor/autoload.php';

session_name('members_session');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => getenv('APP_ENV') !== 'local',
    'httponly' => true,
    'samesite' => 'Lax',
]);
session_start();

$routes = [
    ['GET', '/login', [LoginController::class, 'show']],
    ['POST', '/login', [LoginController::class, 'submit']],
    ['GET', '/profile', [ProfileController::class, 'show']],
    ['POST', '/profile', [ProfileController::class, 'update']],
];

$method = $_SERVER['REQUEST_METHOD'];
$path = rtrim((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH), '/') ?: '/';

foreach ($routes as [$routeMethod, $pattern, [$class, $action]]) {
    // "/things/{id}" matches "/things/42" and calls the action with id: "42"
    $regex = '#^' . preg_replace('#\{(\w+)\}#', '(?P<$1>[^/]+)', $pattern) . '$#';
    if ($method === $routeMethod && preg_match($regex, $path, $matches) === 1) {
        $params = array_filter($matches, is_string(...), ARRAY_FILTER_USE_KEY);
        (new $class(Db::connect()))->$action(...$params);
        exit;
    }
}

http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
echo 'Not found';
