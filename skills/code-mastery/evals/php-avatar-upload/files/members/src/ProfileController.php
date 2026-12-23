<?php

declare(strict_types=1);

namespace App;

use PDO;

final class ProfileController
{
    public function __construct(private readonly PDO $db)
    {
    }

    public function show(): void
    {
        $user = $this->findUser(Auth::requireLogin());
        $this->render($user, [], isset($_GET['saved']));
    }

    public function update(): void
    {
        $userId = Auth::requireLogin();
        Csrf::check();

        $name = is_string($_POST['display_name'] ?? null) ? trim($_POST['display_name']) : '';
        if ($name === '' || mb_strlen($name) > 80) {
            http_response_code(422);
            $user = ['display_name' => $name] + $this->findUser($userId);
            $this->render($user, ['Display name must be between 1 and 80 characters.']);

            return;
        }

        $stmt = $this->db->prepare('UPDATE users SET display_name = :name WHERE id = :id');
        $stmt->execute(['name' => $name, 'id' => $userId]);

        header('Location: /profile?saved=1', true, 303);
    }

    private function findUser(int $id): array
    {
        $stmt = $this->db->prepare('SELECT id, email, display_name, avatar_path FROM users WHERE id = :id');
        $stmt->execute(['id' => $id]);
        $user = $stmt->fetch();
        if ($user === false) {
            unset($_SESSION['user_id']);
            header('Location: /login', true, 302);
            exit;
        }

        return $user;
    }

    private function render(array $user, array $errors = [], bool $saved = false): void
    {
        require dirname(__DIR__) . '/templates/profile.php';
    }
}
