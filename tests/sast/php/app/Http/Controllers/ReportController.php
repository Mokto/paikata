<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

class ReportController extends Controller
{
    public function show(Request $request)
    {
        $sort = $request->input('sort');
        // ruleid: php-sql-injection
        $rows = DB::select("SELECT * FROM reports ORDER BY $sort");
        // ruleid: php-sql-injection
        $more = DB::table('reports')->whereRaw("owner = '" . $request->query('owner') . "'")->get();
        // ok: php-sql-injection
        $bound = DB::table('reports')->whereRaw('owner = ?', [$request->query('owner')])->get();
        // ruleid: php-open-redirect
        return redirect()->away($request->input('return_to'));
    }

    public function proxy(Request $request)
    {
        // ruleid: php-ssrf
        $page = Http::get($request->input('url'));
        // ruleid: php-tls-verification-disabled
        $insecure = Http::withoutVerifying()->get('https://internal.example.invalid');
        // ok: php-open-redirect
        return redirect()->route('reports.index', ['page' => $page->status(), 'i' => $insecure->status()]);
    }

    public function local(string $sql)
    {
        // ok: php-sql-injection
        return DB::select($sql);
    }
}
