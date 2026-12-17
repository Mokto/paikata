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
fn fallback_preserves_syntax_checks_and_uncertain_flows() {
    let provider = php();
    let path = Path::new("index.php");
    assert!(provider.selects(Path::new("page.tpl")));
    assert!(provider.selects(Path::new("page.phtml")));
    assert!(!provider.selects(Path::new("page.php.txt")));
    let deadline = Instant::now() + Duration::from_secs(10);
    for text in [
        "<?php function bad(",
        "<?php md5($x);\0",
        "<?php $name='ver'.'ify'; $options=[$name => false];",
        "<?php $path='php://input'; echo file_get_contents($path);",
        "<?php use function md5 as digest; digest($data);",
        "<?php if ($x) { $a=$_GET['x']; } echo $a;",
        "<?php function show($x){echo $x;} show($_POST['x']);",
        "<?php $key='HTTP_HOST';echo $_SERVER[$key];",
        "<?php (md5)($password);",
        "<?php function data(){return $_GET['q'];} echo (data)();",
        "<?php class C {function __construct(){$this->x=$_GET['q'];} function show(){echo $this->x;}}",
        "<?php function start(){bridge($_GET['q']);} function bridge($q){ENDPOINT($q);} function endpoint($q){echo $q;}",
        "<?php function data(){return $_GET['q'];} function show(){echo data();}",
        "<?php foreach($opts as $k=>$v){$k='cookie_secure';ini_set('session.'.$k,0);}",
        "<?php foreach($opts as $k=>$v){static $k='cookie_secure';ini_set('session.'.$k,0);}",
        "<?php md5(value: $password);",
        "<?php use \\Request as Input; echo Input::get('x');",
        "<?php echo Request::query('q');",
        "<?php $req?->query($db->query($_GET['q']));",
        "<?php $obj->url=request(); echo $obj;",
        "<?php $p->v=request();$name='v';echo $p->$name;",
        "<?php $x=request();static $x='safe';redirect($x);",
        "<?php $url=request(); return;redirect($url);",
        "<?php $x=(fn()=>request())();redirect($x);",
        "<?php class C{function show($v){echo $v;}function go($f,$v){$f($v);}function run(){$f=fn($v)=>$this->show($v);$this->go($f,request());}}",
        "<?php class C{function show($v){redirect($v);}function run(Other $o){$o=new C();$o->show(request());}}",
        "<?php class C{function show($v){if(isset($this->ok[$v]))redirect($v);}function run(){$this->show(request());}}",
        &format!("<?php {}1{};", "(".repeat(80), ")".repeat(80)),
    ] {
        assert!(provider.analyse(path, text.as_bytes(), deadline).is_none());
    }
    assert!(
        provider
            .analyse(path, b"<?php md5($x);", Instant::now())
            .is_none()
    );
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
fn an_unfinished_call_chain_defers_instead_of_reporting_clean() {
    let mut source = String::from("<?php class View {function f0($x){redirect($x);}");
    for i in 1..=16 {
        source.push_str(&format!("function f{i}($x){{$this->f{}($x);}}", i - 1));
    }
    source.push_str("function run(){$this->f16(request());}}");
    let deadline = Instant::now() + Duration::from_secs(10);
    assert!(
        php()
            .analyse(Path::new("view.php"), source.as_bytes(), deadline)
            .is_none()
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
