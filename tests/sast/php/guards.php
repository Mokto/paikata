<?php
const REPORTS = '/srv/reports';
$pdo = new PDO('sqlite:/srv/app.db');
$columns = ['name', 'created_at'];

function sorted_users(PDO $pdo, array $columns)
{
    $sort = $_GET['sort'] ?? 'name';
    if (!in_array($sort, $columns, true)) {
        http_response_code(400);
        exit;
    }
    // ok: php-sql-injection
    return $pdo->query('SELECT * FROM users ORDER BY ' . $sort);
}

function sorted_legacy(PDO $pdo, array $columns)
{
    $sort = $_GET['sort'] ?? 'name';
    if (!in_array($sort, $columns, true)) {
        error_log('unknown sort');
    }
    // ruleid: php-sql-injection
    return $pdo->query('SELECT * FROM users ORDER BY ' . $sort);
}

function report()
{
    $file = realpath(REPORTS . '/' . $_GET['name']);
    if ($file === false || !str_starts_with($file, REPORTS . '/')) {
        http_response_code(404);
        exit;
    }
    // ok: php-path-traversal
    readfile($file);
}

function draft()
{
    $file = REPORTS . '/' . $_GET['name'];
    if (strpos($file, REPORTS) !== 0) {
        return;
    }
    // ruleid: php-path-traversal
    readfile($file);
}

function lookup(array $handlers)
{
    $action = $_GET['action'];
    if (isset($handlers[$action])) {
        // ok: php-command-injection
        system('run-' . $action);
    }
}
