<?php
/**
 * @var array{id: int, email: string, display_name: string, avatar_path: ?string} $user
 * @var list<string> $errors
 * @var bool $saved
 */
$e = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>Your profile</title>
</head>
<body>
    <h1>Your profile</h1>
    <?php if ($saved): ?>
        <p class="notice">Saved.</p>
    <?php endif; ?>
    <?php foreach ($errors as $error): ?>
        <p class="error"><?= $e($error) ?></p>
    <?php endforeach; ?>

    <p>Signed in as <?= $e($user['email']) ?></p>
    <form method="post" action="/profile">
        <input type="hidden" name="_csrf" value="<?= $e(App\Csrf::token()) ?>">
        <label>Display name <input type="text" name="display_name" maxlength="80" required value="<?= $e($user['display_name']) ?>"></label>
        <button type="submit">Save</button>
    </form>
</body>
</html>
