<?php

declare(strict_types=1);

namespace App;

use PDO;

final class Db
{
    private static ?PDO $pdo = null;

    public static function connect(): PDO
    {
        return self::$pdo ??= new PDO(
            getenv('DB_DSN') ?: 'sqlite:' . dirname(__DIR__) . '/storage/members.sqlite',
            getenv('DB_USER') ?: null,
            getenv('DB_PASS') ?: null,
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
            ],
        );
    }
}
