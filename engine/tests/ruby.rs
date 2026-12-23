use engine::scanners::providers::{self, Provider, Tool};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    time::{Duration, Instant},
};

fn ruby() -> &'static dyn Provider {
    providers::providers(Tool::Opengrep)
        .find(|p| p.selects(Path::new("main.rb")))
        .unwrap()
}

#[test]
fn ruby_matches_recorded_opengrep_ranges_without_fallback() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/sast/ruby");
    let provider = ruby();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut actual = BTreeSet::new();
    let mut rules = BTreeSet::new();
    let mut files = 0;
    for entry in walkdir::WalkDir::new(&root) {
        let path = entry.unwrap().into_path();
        if path.extension().is_none_or(|ext| ext != "rb") {
            continue;
        }
        files += 1;
        let name = path.strip_prefix(&root).unwrap().to_str().unwrap();
        assert!(provider.selects(&path), "{name}");
        let src = fs::read(&path).unwrap();
        let matches = provider
            .analyse(&path, &src, deadline)
            .unwrap_or_else(|| panic!("unexpected fallback: {name}"));
        for m in matches {
            rules.insert(m.rule);
            let mut line = src[..m.start].split(|b| *b == b'\n');
            assert_eq!(m.line, line.clone().count());
            assert_eq!(m.column, line.next_back().unwrap().len() + 1);
            assert!(actual.insert(format!("{name}\t{}\t{}\t{}", m.rule, m.start, m.end)));
        }
        assert!(provider.analyse(&path, &src, Instant::now()).is_none());
    }
    assert_eq!(files, 19);
    assert_eq!(rules, provider.policies().iter().copied().collect());
    assert_eq!(
        actual,
        include_str!("ruby.tsv")
            .lines()
            .map(str::to_owned)
            .collect()
    );
}

#[test]
fn matches_opengrep_focus_ranges_and_controls() {
    let cases = [
        (
            "ruby-openssl-peer",
            "http.verify_mode = OpenSSL::SSL::VERIFY_NONE",
            0..44,
            "http.verify_mode = OpenSSL::SSL::VERIFY_PEER",
        ),
        (
            "rails-production-ssl",
            "config.force_ssl = false",
            0..24,
            "config.force_ssl = true",
        ),
        (
            "ruby-sql-injection",
            "User.where(\"x = #{params[:q]}\")",
            11..30,
            "User.where(\"x = ?\", params[:q])",
        ),
        (
            "ruby-command-injection",
            "system(\"ls #{path}\")",
            7..19,
            "system(\"ls\", path)",
        ),
        (
            "ruby-code-injection",
            "eval(params[:code])",
            5..18,
            "eval(\"fixed\")",
        ),
        (
            "ruby-unsafe-reflection",
            "params[:name].constantize",
            0..13,
            "User.name.constantize",
        ),
        (
            "ruby-path-traversal",
            "File.read(params[:file])",
            10..23,
            "File.read(File.basename(params[:file]))",
        ),
        (
            "ruby-ssrf",
            "HTTParty.get(params[:url])",
            13..25,
            "HTTParty.get(\"https://example.test/a/#{params[:id]}\")",
        ),
        (
            "ruby-open-redirect",
            "redirect_to params[:url]",
            12..24,
            "redirect_to home_path(params[:page])",
        ),
        (
            "ruby-reflected-xss",
            "raw(params[:html])",
            4..17,
            "raw(h(params[:html]))",
        ),
        (
            "ruby-unsafe-html-safe",
            "\"<b>#{name}</b>\".html_safe",
            0..26,
            "\"<b>#{h(name)}</b>\".html_safe",
        ),
        (
            "ruby-template-injection",
            "ERB.new(params[:template])",
            8..25,
            "ERB.new(\"fixed\")",
        ),
        (
            "ruby-unsafe-deserialization",
            "YAML.load(params[:body])",
            10..23,
            "YAML.safe_load(params[:body])",
        ),
        (
            "ruby-regex-injection",
            "Regexp.new(params[:pattern])",
            11..27,
            "Regexp.new(Regexp.escape(params[:pattern]))",
        ),
        (
            "rails-mass-assignment",
            "params.permit!",
            0..14,
            "params.slice(:id).permit!",
        ),
        (
            "rails-csrf-disabled",
            "skip_forgery_protection",
            0..23,
            "skip_before_action :set_locale",
        ),
        (
            "ruby-insecure-random",
            "token = Random.rand(100)",
            8..24,
            "token = SecureRandom.hex(16)",
        ),
        (
            "ruby-weak-hash",
            "Digest::MD5.hexdigest(data)",
            0..27,
            "Digest::SHA256.hexdigest(data)",
        ),
        (
            "ruby-weak-cipher",
            "OpenSSL::Cipher.new(\"des\")",
            0..26,
            "OpenSSL::Cipher.new(\"aes-256-gcm\")",
        ),
        (
            "ruby-jwt-unverified",
            "JWT.decode(data, key, false)",
            0..28,
            "JWT.decode(data, key, true)",
        ),
        (
            "ruby-hardcoded-secret",
            "config.secret_key_base = \"example-test-value\"",
            0..45,
            "config.secret_key_base = ENV[\"KEY\"]",
        ),
        (
            "ruby-cookie-insecure",
            "cookies[:id] = {secure: false}",
            0..30,
            "cookies[:id] = {secure: true}",
        ),
        (
            "ruby-cors-any-origin-credentials",
            "allow do\n  origins \"*\"\n  resource \"/api\", credentials: true\nend",
            25..59,
            "allow do\n  origins \"https://example.test\"\n  resource \"/api\", credentials: true\nend",
        ),
        (
            "rails-production-debug-errors",
            "config.consider_all_requests_local = true",
            0..41,
            "config.consider_all_requests_local = false",
        ),
        (
            "sinatra-show-exceptions",
            "set :show_exceptions, true",
            0..26,
            "set :show_exceptions, false",
        ),
        (
            "ruby-xml-external-entities",
            "Nokogiri::XML::ParseOptions::NOENT",
            0..34,
            "Nokogiri::XML::ParseOptions::NONET",
        ),
    ];
    let provider = ruby();
    assert_eq!(cases.len(), provider.policies().len());
    let path = Path::new("config/environments/production.rb");
    let deadline = Instant::now() + Duration::from_secs(10);
    for (rule, positive, range, negative) in cases {
        let prefix = "# café\r\n  ";
        let src = format!("{prefix}{positive}\n");
        let matches = provider
            .analyse(path, src.as_bytes(), deadline)
            .expect(rule);
        assert_eq!(matches.len(), 1, "{rule}");
        let m = &matches[0];
        let before = &src.as_bytes()[..prefix.len() + range.start];
        assert_eq!(m.rule, rule);
        assert_eq!(
            m.start..m.end,
            prefix.len() + range.start..prefix.len() + range.end,
            "{rule}"
        );
        assert_eq!(m.line, 1 + before.iter().filter(|&&b| b == b'\n').count());
        assert_eq!(
            m.column,
            1 + before.rsplit(|&b| b == b'\n').next().unwrap().len()
        );
        assert!(
            provider
                .analyse(path, negative.as_bytes(), deadline)
                .expect(rule)
                .is_empty(),
            "{rule}"
        );
    }
}

#[test]
fn sanitizers_require_the_policy_receiver_and_argument_count() {
    let path = Path::new("main.rb");
    let deadline = Instant::now() + Duration::from_secs(10);
    for (sink, sanitized, unsanitized) in [
        ("where", "db.escape(params[:q])", "escape(params[:q])"),
        ("raw", "sanitize(params[:q])", "obj.sanitize(params[:q])"),
        (
            "system",
            "params[:q].shellescape",
            "shellescape(params[:q])",
        ),
        (
            "File.read",
            "File.basename(params[:q])",
            "obj.basename(params[:q])",
        ),
        ("eval", "params[:q].to_i", "params[:q].to_i(1)"),
    ] {
        let src = format!("{sink}({sanitized})\n{sink}({unsanitized})");
        let matches = ruby().analyse(path, src.as_bytes(), deadline).expect(sink);
        assert_eq!(matches.len(), 1, "{sink}");
        let m = &matches[0];
        assert_eq!(&src[m.start..m.end], unsanitized);
    }
}

#[test]
fn chained_rescue_modifiers_stop_at_the_depth_limit() {
    let dir = tempfile::tempdir().unwrap();
    let src = "x rescue ".repeat(12000) + "x";
    std::fs::write(dir.path().join("deep.rb"), src).unwrap();
    std::fs::write(dir.path().join("normal.rb"), "eval(params)").unwrap();
    let result = providers::analyse(
        dir.path(),
        Tool::Opengrep,
        &[ruby()],
        1,
        Instant::now() + Duration::from_secs(10),
    );
    assert!(!result[0].contains_key(Path::new("deep.rb")));
    assert_eq!(result[0][Path::new("normal.rb")].len(), 1);
}

#[test]
fn ruby_statement_and_expression_flows() {
    let deadline = Instant::now() + Duration::from_secs(10);
    for (source, rule, focus) in [
        ("def f; q=params; eval(q); end", "ruby-code-injection", "q"),
        (
            "def f; q=params; log(q); eval(q.to_s); end",
            "ruby-code-injection",
            "q.to_s",
        ),
        (
            "def f; q=(params); YAML.load(q); end",
            "ruby-unsafe-deserialization",
            "q",
        ),
        (
            "require params[:key]",
            "ruby-code-injection",
            "params[:key]",
        ),
        (
            r##"Item.select(:id, *names.map { |v| Arel.sql("id = #{v}") })"##,
            "ruby-sql-injection",
            "\"id = #{v}\"",
        ),
        (
            "def f(item); item[:key]=params; raw(item); end",
            "ruby-reflected-xss",
            "item",
        ),
        (
            "Item.where(\"id in (#{\n x\n .where(q)\n .to_sql\n})\")",
            "ruby-sql-injection",
            "\"id in (#{\n x\n .where(q)\n .to_sql\n})\"",
        ),
    ] {
        let hits = ruby()
            .analyse(Path::new("flow.rb"), source.as_bytes(), deadline)
            .unwrap();
        assert_eq!(hits.len(), 1, "{source}");
        assert_eq!(hits[0].rule, rule);
        let start = source.rfind(focus).unwrap();
        assert_eq!(hits[0].start..hits[0].end, start..start + focus.len());
    }
    for source in [
        "def f; q=params; log(q); eval(q); end",
        "def f; q=(params); eval(q); end",
        "def f; @item.name=params; raw(@item); end",
        "def f; item[:key]=params; raw(item); end",
        "Item.where(\"id in (#{\n Foo\n .where(q)\n .to_sql\n})\")",
        "q = begin; if ok; 'a'; else; 'b'; end; end; Item.where(\"id = #{q}\")",
        "if opts.key?(:id)\nq=<<~SQL\n a\n b\nSQL\nItem.where(\"id = #{q}\")\nend",
    ] {
        let hits = ruby()
            .analyse(Path::new("flow.rb"), source.as_bytes(), deadline)
            .unwrap();
        assert!(hits.is_empty(), "{source}");
    }
}

#[test]
fn keeps_local_flows_separate_and_respects_limits() {
    let provider = ruby();
    let path = Path::new("main.rb");
    let deadline = Instant::now() + Duration::from_secs(10);
    let run = |s: &str| provider.analyse(path, s.as_bytes(), deadline);
    let src = "def a; x = params[:file]; File.read(x); end\ndef b; File.read(x); end";
    let found = run(src).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].rule, "ruby-path-traversal");
    assert_eq!(&src[found[0].start..found[0].end], "x");
    for (src, rule, range) in [
        (
            "system(<<~SH)\nls #{x}\nSH\n",
            "ruby-command-injection",
            7..24,
        ),
        (
            "User.where(Arel.sql(params[:x]))",
            "ruby-sql-injection",
            11..31,
        ),
        ("eval(eval(params[:x]))", "ruby-code-injection", 5..21),
        (
            "Item.where(\"a = #{v}\".count).count",
            "ruby-sql-injection",
            11..27,
        ),
        (
            "a, b = params[:file].split('/'); File.read(b)",
            "ruby-path-traversal",
            43..44,
        ),
    ] {
        let hits = run(src).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, rule);
        assert_eq!(hits[0].start..hits[0].end, range);
    }
    assert!(run("config.force_ssl = false").unwrap().is_empty());
    assert!(run("Item.where(\"a = #{v}\".count)").unwrap().is_empty());
    assert!(
        run("Item.where(xs.map { |x| \"id = #{x}\" })")
            .unwrap()
            .is_empty()
    );
    let hits = run("x = params[:q] if ok; eval(x)").unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule, "ruby-code-injection");
    assert_eq!(hits[0].start..hits[0].end, 27..28);
    assert!(
        run("File.read(params[:file]) if allowed.include?(params[:file])")
            .unwrap()
            .is_empty()
    );
    for guard in ["unless allowed.include?(x)", "if !allowed.include?(x)"] {
        let source = format!("x = params[:file]; raise Error {guard}; File.read(x)");
        assert!(run(&source).unwrap().is_empty());
    }
    assert!(run(&"x".repeat(131073)).unwrap().is_empty());
    assert!(run(&"(".repeat(257)).is_none());
    assert!(run(&format!("begin\nx\n{}end", "rescue A\nx\n".repeat(385))).is_none());
    assert!(
        provider
            .analyse(path, b"eval(params)", Instant::now())
            .is_none()
    );
    assert!(provider.analyse(path, b"\xff", deadline).is_none());
    assert!(run("# Encoding: shift_jis\neval(params)").is_none());
    assert!(run("a\0eval(params)").is_none());
    assert_eq!(run("\u{feff}eval(params)").unwrap().len(), 1);
    for name in ["Gemfile", "Rakefile", "app.ru", "main.RB", "view.erb"] {
        assert!(!provider.selects(Path::new(name)));
    }
}
