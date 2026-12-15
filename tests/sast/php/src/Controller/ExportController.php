<?php
namespace App\Controller;

use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

class ExportController
{
    public function export(Request $request, \PDO $db): Response
    {
        $format = $request->query->get('format');
        // ruleid: php-command-injection
        exec('export --format ' . $format, $lines);
        // ruleid: php-sql-injection
        $db->exec("DELETE FROM exports WHERE name = '" . $request->request->get('name') . "'");
        // ok: php-sql-injection
        $db->prepare('DELETE FROM exports WHERE name = ?')->execute([$request->request->get('name')]);
        if ($request->query->has('back')) {
            // ruleid: php-open-redirect
            return new RedirectResponse($request->query->get('back'));
        }
        // ok: php-open-redirect
        return new RedirectResponse('/exports');
    }
}
