<?php
$conn = mysqli_connect('localhost', 'app', getenv('DB_PASSWORD'), 'app');
$pdo = new PDO('sqlite:/srv/app.db');

$host = $_GET['host'];
// ruleid: php-command-injection
$out = shell_exec('ping -c 1 ' . $host);
// ok: php-command-injection
$safe = shell_exec('ping -c 1 ' . escapeshellarg($host));
// ruleid: php-command-injection
system("nslookup {$_POST['name']}");
// ok: php-command-injection
system('uptime');
// Opengrep 2.1 does not treat PHP's backtick operator as a shell call.
// todoruleid: php-command-injection
$listing = `ls {$_GET['dir']}`;

$id = $_GET['id'];
// ruleid: php-sql-injection
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");
// ok: php-sql-injection
$typed = mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . intval($id));
// ruleid: php-sql-injection
$rows = $pdo->query('SELECT * FROM orders WHERE owner = ' . $_REQUEST['owner']);
// ok: php-sql-injection
$stmt = $pdo->prepare('SELECT * FROM orders WHERE owner = ?');
$stmt->execute([$_REQUEST['owner']]);

$name = $_GET['name'] ?? '';
// ruleid: php-reflected-xss
echo "<h1>Hello $name</h1>";
// ok: php-reflected-xss
echo '<h1>Hello ' . htmlspecialchars($name, ENT_QUOTES) . '</h1>';
// ok: php-reflected-xss
echo json_encode(['name' => $name]);

$page = $_GET['page'];
// ruleid: php-file-inclusion
include $page . '.php';
// ok: php-file-inclusion
include __DIR__ . '/templates/footer.php';

// ruleid: php-path-traversal
readfile('/srv/files/' . $_GET['file']);
// ok: php-path-traversal
readfile('/srv/files/' . basename($_GET['file']));
// ruleid: php-path-traversal
$data = file_get_contents('/srv/data/' . $_GET['doc']);
// ok: php-path-traversal
$body = file_get_contents('php://input');

// ruleid: php-code-injection
eval('$x = ' . $_POST['expr'] . ';');
// ruleid: php-code-injection
call_user_func($_GET['action']);
// ok: php-code-injection
call_user_func('render_home');

$url = $_GET['url'];
// ruleid: php-ssrf
$ch = curl_init($url);
// ok: php-ssrf
$api = curl_init('https://api.example.invalid/items/' . $id);

// ruleid: php-open-redirect
header('Location: ' . $_GET['next']);
// ruleid: php-open-redirect
header("location:" . $_GET['back']);
// ok: php-open-redirect
header('Location: /home');
// ok: php-open-redirect
header('X-Trace: ' . $_GET['trace']);

// ruleid: php-unsafe-deserialization
$prefs = unserialize($_COOKIE['prefs']);
// ok: php-unsafe-deserialization
$plain = unserialize($_COOKIE['prefs'], ['allowed_classes' => false]);
// ok: php-unsafe-deserialization
$json = json_decode($_COOKIE['prefs'], true);

// ruleid: php-extract-request
extract($_POST);
// ok: php-extract-request
extract(['title' => 'Home']);
