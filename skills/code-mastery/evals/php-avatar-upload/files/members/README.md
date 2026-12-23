# members

Small members area (login + profile). Plain PHP 8.3, PDO, no framework.

    composer install
    sqlite3 storage/members.sqlite < schema.sql
    APP_ENV=local php -S localhost:8000 -t public public/index.php

Create a user (hash from `php -r 'echo password_hash("change-me", PASSWORD_DEFAULT);'`):

    sqlite3 storage/members.sqlite "INSERT INTO users (email, display_name, password_hash) VALUES ('me@example.com', 'Me', '<hash>')"

`DB_DSN`, `DB_USER` and `DB_PASS` override the default SQLite database.
