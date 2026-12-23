use engine::scanners::providers::{self, Provider, Tool};
use std::{
    collections::BTreeSet,
    path::Path,
    time::{Duration, Instant},
};

fn php() -> &'static dyn Provider {
    providers::providers(Tool::Opengrep)
        .find(|p| p.selects(Path::new("index.php")))
        .unwrap()
}

#[test]
fn matches_opengrep_ranges_for_all_twenty_policies() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/sast/php");
    let deadline = Instant::now() + Duration::from_secs(30);
    let [complete] = providers::analyse(&root, Tool::Opengrep, &[php()], 2, deadline)
        .try_into()
        .unwrap();
    assert_eq!(complete.len(), 6);
    let mut actual = BTreeSet::new();
    let mut rules = BTreeSet::new();
    for (path, matches) in complete {
        let bytes = std::fs::read(root.join(&path)).unwrap();
        for m in matches {
            let prefix = &bytes[..m.start];
            let line = prefix.iter().filter(|&&b| b == b'\n').count() + 1;
            let col = prefix.rsplit(|&b| b == b'\n').next().unwrap().len() + 1;
            assert_eq!((m.line, m.column), (line, col));
            rules.insert(m.rule);
            assert!(actual.insert(format!(
                "{}\t{}\t{}\t{}",
                path.display(),
                m.rule,
                m.start,
                m.end
            )));
        }
    }
    assert_eq!(rules.len(), 20);
    assert_eq!(
        actual,
        include_str!("php/expected.tsv")
            .lines()
            .map(str::to_owned)
            .collect()
    );
}

#[test]
fn previously_deferred_flows_match_recorded_opengrep_ranges() {
    let provider = php();
    let path = Path::new("index.php");
    assert!(provider.selects(Path::new("page.tpl")));
    assert!(provider.selects(Path::new("page.phtml")));
    assert!(!provider.selects(Path::new("page.php.txt")));
    let deadline = Instant::now() + Duration::from_secs(10);
    for (text, expected) in [
        (
            "<?php $name='ver'.'ify'; $options=[$name => false];",
            &[("php-tls-verification-disabled", 34, 50)][..],
        ),
        (
            "<?php $path='php://input'; echo file_get_contents($path);",
            &[("php-reflected-xss", 32, 56)],
        ),
        (
            "<?php use function md5 as digest; digest($data);",
            &[("php-weak-hash", 34, 47)],
        ),
        (
            "<?php if ($x) { $a=$_GET['x']; } echo $a;",
            &[("php-reflected-xss", 38, 40)],
        ),
        (
            "<?php function show($x){echo $x;} show($_POST['x']);",
            &[("php-reflected-xss", 29, 31)],
        ),
        (
            "<?php $key='HTTP_HOST';echo $_SERVER[$key];",
            &[("php-reflected-xss", 28, 42)],
        ),
        (
            "<?php (md5)($password);",
            &[("php-password-fast-hash", 7, 22), ("php-weak-hash", 7, 22)],
        ),
        (
            "<?php function data(){return $_GET['q'];} echo (data)();",
            &[("php-reflected-xss", 48, 55)],
        ),
        (
            "<?php class C {function __construct(){$this->x=$_GET['q'];} function show(){echo $this->x;}}",
            &[("php-reflected-xss", 81, 89)],
        ),
        (
            "<?php function start(){bridge($_GET['q']);} function bridge($q){ENDPOINT($q);} function endpoint($q){echo $q;}",
            &[],
        ),
        (
            "<?php function data(){return $_GET['q'];} function show(){echo data();}",
            &[("php-reflected-xss", 63, 69)],
        ),
        (
            "<?php foreach($opts as $k=>$v){$k='cookie_secure';ini_set('session.'.$k,0);}",
            &[("php-cookie-insecure", 50, 74)],
        ),
        (
            "<?php foreach($opts as $k=>$v){static $k='cookie_secure';ini_set('session.'.$k,0);}",
            &[("php-cookie-insecure", 57, 81)],
        ),
        ("<?php md5(value: $password);", &[("php-weak-hash", 6, 27)]),
        (
            "<?php use \\Request as Input; echo Input::get('x');",
            &[("php-reflected-xss", 34, 49)],
        ),
        (
            "<?php echo Request::query('q');",
            &[("php-reflected-xss", 11, 30), ("php-sql-injection", 26, 29)],
        ),
        ("<?php $req?->query($db->query($_GET['q']));", &[]),
        (
            "<?php $obj->url=request(); echo $obj;",
            &[("php-reflected-xss", 32, 36)],
        ),
        (
            "<?php $p->v=request();$name='v';echo $p->$name;",
            &[("php-reflected-xss", 37, 46)],
        ),
        ("<?php $x=request();static $x='safe';redirect($x);", &[]),
        ("<?php $url=request(); return;redirect($url);", &[]),
        (
            "<?php $x=(fn()=>request())();redirect($x);",
            &[("php-open-redirect", 38, 40)],
        ),
        (
            "<?php class C{function show($v){echo $v;}function go($f,$v){$f($v);}function run(){$f=fn($v)=>$this->show($v);$this->go($f,request());}}",
            &[("php-reflected-xss", 37, 39)],
        ),
        (
            "<?php class C{function show($v){redirect($v);}function run(Other $o){$o=new C();$o->show(request());}}",
            &[("php-open-redirect", 41, 43)],
        ),
        (
            "<?php class C{function show($v){if(isset($this->ok[$v]))redirect($v);}function run(){$this->show(request());}}",
            &[],
        ),
    ] {
        let hits = provider
            .analyse(path, text.as_bytes(), deadline)
            .expect("native PHP");
        assert_eq!(
            hits.iter()
                .map(|m| (m.rule, m.start, m.end))
                .collect::<Vec<_>>(),
            expected
        );
    }
    let aliases = format!(
        "<?php use {} as A; {}",
        "X".repeat(8192),
        "A();".repeat(1024)
    );
    assert!(
        provider
            .analyse(path, aliases.as_bytes(), deadline)
            .is_none()
    );
    let nested = format!("<?php {}1{};", "(".repeat(2100), ")".repeat(2100));
    assert!(
        provider
            .analyse(path, nested.as_bytes(), deadline)
            .is_none()
    );
    assert!(
        provider
            .analyse(path, b"<?php md5($x);", Instant::now())
            .is_none()
    );
}

#[test]
fn curl_reports_the_enclosing_statement_once_even_in_closures() {
    let provider = php();
    for (source, start, end) in [
        (
            r#"<?php $x=curl_setopt($c,CURLOPT_SSL_VERIFYHOST,0);"#,
            6,
            50,
        ),
        (
            r#"<?php return foo(curl_setopt($c,CURLOPT_SSL_VERIFYHOST,0));"#,
            6,
            58,
        ),
        (
            r#"<?php $f=fn()=>curl_setopt($c,CURLOPT_SSL_VERIFYHOST,0);"#,
            6,
            56,
        ),
        (
            r#"<?php $a = function(){foo(curl_setopt($c,CURLOPT_SSL_VERIFYHOST,0));};"#,
            22,
            68,
        ),
        (
            r#"<?php foo(function(){if(curl_setopt($c,CURLOPT_SSL_VERIFYHOST,0)){}});"#,
            6,
            70,
        ),
    ] {
        let deadline = Instant::now() + Duration::from_secs(10);
        let rows = provider
            .analyse(Path::new("view.php"), source.as_bytes(), deadline)
            .expect("native PHP");
        assert_eq!(
            rows.iter()
                .map(|m| (m.rule, m.start, m.end))
                .collect::<Vec<_>>(),
            [("php-curl-host", start, end)]
        );
    }
}

#[test]
fn shared_flow_matches_recorded_php_ranges() {
    let provider = php();
    for (source, expected) in [
        (
            r#"<?php $x = 0;foreach([request()] as $x){echo $x;}"#,
            Some((45, 47)),
        ),
        (
            r#"<?php [$x,$y]=[request(),0]; echo $x;echo $y;"#,
            Some((34, 36)),
        ),
        (
            r#"<?php $x=request(); if(isset($choices[$x]) && $a && $b){echo $x;}"#,
            None,
        ),
        (
            r#"<?php $x=request(); if(isset($choices[$x]) && $a){echo $x;} elseif ($b) {echo 1;}"#,
            Some((55, 57)),
        ),
        (
            r#"<?php function f($x){if($x)return request(); $a[0]=f(1);$a[1]=f(1);return $a;} echo f(0);"#,
            Some((84, 88)),
        ),
        (
            r#"<?php class A{function __construct(){global $x; $x=request();} function view(){global $x;echo $x;}}"#,
            Some((94, 96)),
        ),
        (
            r#"<?php class A{function __construct(){global $x; $x=request();} function view(){echo $x;}}"#,
            None,
        ),
        (
            r#"<?php class A{function __construct(){$this->a["q"]=request();}function f(){return $this->a;}function g(){return $this->a["q"];}function view(){echo $this->f();echo $this->g();}}"#,
            Some((164, 174)),
        ),
    ] {
        let deadline = Instant::now() + Duration::from_secs(10);
        let rows = provider
            .analyse(Path::new("view.php"), source.as_bytes(), deadline)
            .expect("native PHP");
        assert_eq!(
            rows.iter()
                .map(|m| (m.rule, m.start, m.end))
                .collect::<Vec<_>>(),
            expected
                .map(|(a, b)| ("php-reflected-xss", a, b))
                .into_iter()
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn independent_methods_and_dynamic_loop_keys_need_no_fallback() {
    let source = br#"<?php
        class View {
            function load() { return $_GET['q']; }
            function send() { $this->render(); }
            function cached() { static $value; return $value; }
            function render() { echo $this->body; }
        }
        foreach ($options as $key => $value) {
            ini_set('session.' . $key, $value);
        }
        if ($enabled) { fopen('php://temp', 'w'); }
        ini_set('session.cookie_secure', 0);
    "#;
    let matches = php()
        .analyse(
            Path::new("view.php"),
            source,
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(
        (matches[0].rule, matches[0].line),
        ("php-cookie-insecure", 12)
    );
}

#[test]
fn follows_method_arguments_and_returns_at_the_original_sink_ranges() {
    let deadline = Instant::now() + Duration::from_secs(10);
    for (source, expected) in [
        (
            r"<?php class View {
                function run() { return $this->service->get()->render(request(), 'ok'); }
                function render($value, $other) { return $this->send($other, $value); }
                function send($safe, $url) {
                    $this->db->prepare($url);
                    redirect($safe);
                    return new RedirectResponse($url->target());
                }
            }",
            &[
                ("php-sql-injection", "$url"),
                ("php-open-redirect", "$url->target()"),
            ][..],
        ),
        (
            r"<?php class View {
                function read() { return request(); }
                function build() { return new Link($this->read()); }
                function send($link) { return new RedirectResponse($link->target()); }
                function run() { return $this->send($this->build()); }
            }",
            &[("php-open-redirect", "$link->target()")],
        ),
        (
            r"<?php class View {
                function send($request) {
                    $params = new Values($request->route()->params());
                    $url = build($params->only('target'));
                    if (needsPrefix($url)) { $url = prefix($url); }
                    return new RedirectResponse($url);
                }
            }",
            &[("php-open-redirect", "$url")],
        ),
        (
            r"<?php class View {
                function send($x) { return redirect($x); }
                function run(Other $view) { return $view->send(request()); }
            }",
            &[],
        ),
        (
            r"<?php class View {
                function run($request) { return $this->show($request->route(), 'ok'); }
                function show($ignored, $url) { return redirect($url); }
            }",
            &[],
        ),
        (
            r"<?php use Vendor\Request as Input;
            class Service {
                function send($method) {
                    $h=hash($method,$this->value);
                    openssl_encrypt($this->data, strtolower($this->cipher), $this->key);
                    $opts=['verify'=>env('VERIFY',true)];
                    return unserialize($this->data,['allowed_classes'=>$this->allowed]);
                }
            }",
            &[(
                "php-unsafe-deserialization",
                "unserialize($this->data,['allowed_classes'=>$this->allowed])",
            )],
        ),
        (
            r"<?php $db::prepare($_GET['q']); X::whereRaw($_GET['q']); X::request('GET',$_GET['u']);",
            &[
                ("php-sql-injection", "$_GET['q']"),
                ("php-sql-injection", "$_GET['q']"),
                ("php-ssrf", "$_GET['u']"),
            ],
        ),
        (
            r"<?php X::loadXML($s,LIBXML_NOENT);X::query(X::quote($_GET['q']));",
            &[("php-xml-external-entities", "X::loadXML($s,LIBXML_NOENT)")],
        ),
    ] {
        let found = php()
            .analyse(Path::new("view.php"), source.as_bytes(), deadline)
            .expect("native method analysis");
        assert_eq!(
            found
                .iter()
                .map(|m| (m.rule, &source[m.start..m.end]))
                .collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn follows_the_long_call_chain_to_the_original_sink() {
    let mut source = String::from("<?php class View {function f0($x){redirect($x);}");
    for i in 1..=16 {
        source.push_str(&format!("function f{i}($x){{$this->f{}($x);}}", i - 1));
    }
    source.push_str("function run(){$this->f16(request());}}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let hits = php()
        .analyse(Path::new("view.php"), source.as_bytes(), deadline)
        .unwrap();
    assert_eq!(
        hits.iter()
            .map(|m| (m.rule, m.start, m.end))
            .collect::<Vec<_>>(),
        [("php-open-redirect", 43, 45)]
    );
}

#[test]
fn tracks_byte_columns_legacy_arrays_and_reassignment() {
    let src =
        "<?php /* ø */ $x=$_POST['q'];echo $x;$x='ok';echo $x;\r\n$options=array('verify'=>false);";
    let found = php()
        .analyse(
            Path::new("index.php"),
            src.as_bytes(),
            Instant::now() + Duration::from_secs(10),
        )
        .unwrap();
    let [echo, array] = found.as_slice() else {
        panic!("expected two matches")
    };
    assert_eq!(
        (echo.rule, echo.line, echo.column, echo.end - echo.start),
        ("php-reflected-xss", 1, src.find("echo").unwrap() + 6, 2)
    );
    assert_eq!(
        (array.rule, array.line, array.column, array.end),
        ("php-tls-verification-disabled", 2, 15, src.len() - 1)
    );
}
