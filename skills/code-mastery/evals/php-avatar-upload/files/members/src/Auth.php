<?php

declare(strict_types=1);

namespace App;

final class Auth
{
    public static function userId(): ?int
    {
        $id = $_SESSION['user_id'] ?? null;

        return is_int($id) ? $id : null;
    }

    public static function requireLogin(): int
    {
        $id = self::userId();
        if ($id === null) {
            header('Location: /login', true, 302);
            exit;
        }

        return $id;
    }

    public static function login(int $userId): void
    {
        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
    }
}
