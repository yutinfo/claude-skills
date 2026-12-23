<?php

declare(strict_types=1);

namespace App;

use PDO;

final class LoginController
{
    public function __construct(private readonly PDO $db)
    {
    }

    public function show(?string $error = null): void
    {
        require dirname(__DIR__) . '/templates/login.php';
    }

    public function submit(): void
    {
        Csrf::check();

        $email = is_string($_POST['email'] ?? null) ? trim($_POST['email']) : '';
        $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';

        $stmt = $this->db->prepare('SELECT id, password_hash FROM users WHERE email = :email');
        $stmt->execute(['email' => $email]);
        $user = $stmt->fetch();

        if ($user === false || !password_verify($password, $user['password_hash'])) {
            http_response_code(401);
            $this->show('Wrong email or password.');

            return;
        }

        Auth::login((int) $user['id']);
        header('Location: /profile', true, 303);
    }
}
