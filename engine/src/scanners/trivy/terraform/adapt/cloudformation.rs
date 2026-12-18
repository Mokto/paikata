//! Trivy 0.77's CloudFormation parser (`pkg/iac/scanners/cloudformation/parser`) and adapters
//! (`pkg/iac/adapters/cloudformation`), producing the cloud state the native checks read.
//! Trivy resolves intrinsic functions lazily and marks a failed one as unresolved, which can
//! change how an enclosing function resolves the next time. Anything whose result could depend
//! on that, on Go's map order or on a value this port doesn't reproduce exactly marks the
//! template for Trivy instead.

mod aws;

use super::{Meta, compact, unsure};
use granit_parser::{Event, Parser};
use serde_json::{Value as J, json};
use std::{collections::BTreeMap, rc::Rc};

/// Resource types Trivy's adapters read. A template with any other of these goes to Trivy.
pub(super) const READ: &[&str] = &[
    "AWS::AccessAnalyzer::Analyzer",
    "AWS::ApiGateway::RestApi",
    "AWS::ApiGateway::Stage",
    "AWS::ApiGatewayV2::Api",
    "AWS::ApiGatewayV2::Stage",
    "AWS::Athena::WorkGroup",
    "AWS::AutoScaling::LaunchConfiguration",
    "AWS::CloudFront::Distribution",
    "AWS::CloudTrail::Trail",
    "AWS::CodeBuild::Project",
    "AWS::Config::ConfigurationAggregator",
    "AWS::DAX::Cluster",
    "AWS::DocDB::DBCluster",
    "AWS::DocDB::DBInstance",
    "AWS::DynamoDB::Table",
    "AWS::EC2::Instance",
    "AWS::EC2::LaunchTemplate",
    "AWS::EC2::NetworkAcl",
    "AWS::EC2::NetworkAclEntry",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::SecurityGroupEgress",
    "AWS::EC2::SecurityGroupIngress",
    "AWS::EC2::Subnet",
    "AWS::EC2::Volume",
    "AWS::EC2::VPC",
    "AWS::EC2::FlowLog",
    "AWS::ECR::Repository",
    "AWS::ECS::Cluster",
    "AWS::ECS::TaskDefinition",
    "AWS::EFS::FileSystem",
    "AWS::EKS::Cluster",
    "AWS::ElastiCache::CacheCluster",
    "AWS::ElastiCache::ReplicationGroup",
    "AWS::ElastiCache::SecurityGroup",
    "AWS::ElasticLoadBalancingV2::Listener",
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::Elasticsearch::Domain",
    "AWS::OpenSearchService::Domain",
    "AWS::IAM::AccessKey",
    "AWS::IAM::Group",
    "AWS::IAM::Policy",
    "AWS::IAM::Role",
    "AWS::IAM::User",
    "AWS::Kinesis::Stream",
    "AWS::Lambda::Function",
    "AWS::Lambda::Permission",
    "AWS::Logs::LogGroup",
    "AWS::AmazonMQ::Broker",
    "AWS::MSK::Cluster",
    "AWS::Neptune::DBCluster",
    "AWS::RDS::DBCluster",
    "AWS::RDS::DBInstance",
    "AWS::RDS::DBParameterGroup",
    "AWS::RDS::DBSecurityGroup",
    "AWS::Redshift::Cluster",
    "AWS::Redshift::ClusterSecurityGroup",
    "AWS::S3::Bucket",
    "AWS::S3::BucketPolicy",
    "AWS::SNS::Topic",
    "AWS::SQS::Queue",
    "AWS::SQS::QueuePolicy",
    "AWS::SSM::Secret",
    "AWS::SecretsManager::Secret",
    "AWS::WorkSpaces::Workspace",
    "AWS::Serverless::Api",
    "AWS::Serverless::Application",
    "AWS::Serverless::Function",
    "AWS::Serverless::HttpApi",
    "AWS::Serverless::SimpleTable",
    "AWS::Serverless::StateMachine",
];

/// Parse and adapt one CloudFormation template, or `None` to leave it to Trivy.
pub(in crate::scanners::trivy) fn decode(path: &str, text: &str) -> Option<J> {
    super::UNSURE.with(|u| u.set(false));
    let t = Template::parse(path, text)?;
    if t.resources.values().any(|r| {
        (READ.contains(&r.typ.as_str()) || r.typ.starts_with("AWS::Serverless::"))
            && !aws::SUPPORTED.contains(&r.typ.as_str())
    }) {
        return None;
    }
    let mut state = json!({ "aws": aws::adapt(&t) });
    if super::UNSURE.with(|u| u.replace(false)) || !compact(&mut state, &mut 1_000_000) {
        return None;
    }
    Some(state)
}

fn give_up() {
    unsure();
}

// ---- syntax: one YAML or JSON document as a node tree with yaml.v3 or x/json lines ----

#[derive(Debug)]
enum Node {
    Scalar {
        text: String,
        plain: bool,
        tag: Option<String>,
    },
    Seq(Vec<Located>, Option<String>),
    Map(Vec<(Located, Located)>, Option<String>),
}

#[derive(Debug)]
struct Located {
    node: Node,
    line: u32,
    /// Line of the last token, for JSON locations.
    last: u32,
}

impl Node {
    fn tag(&self) -> Option<&str> {
        match self {
            Node::Scalar { tag, .. } | Node::Seq(_, tag) | Node::Map(_, tag) => tag.as_deref(),
        }
    }
}

fn syntax(text: &str, json: bool) -> Option<Located> {
    if text.contains(['\u{85}', '\u{2028}', '\u{2029}', '\u{feff}'])
        || text.split('\r').skip(1).any(|s| !s.starts_with('\n'))
        || text.contains("trivy:")
        || text.contains("tfsec:")
    {
        return None;
    }
    let options = granit_parser::options! {
        disallow_directives: true,
        strict_indentation: true,
        flow_nesting_limit: 64,
        block_nesting_limit: 64,
        block_scalar_eof_without_line_feed: true,
    };
    let mut events = 400_000usize;
    let mut tokens = Parser::new_from_str_with_options(text, options).map_while(|r| {
        events = events.checked_sub(1)?;
        let (event, span) = r.ok()?;
        if event.anchor_id().is_some() {
            return None;
        }
        Some((event, span))
    });
    if !matches!(tokens.next()?.0, Event::StreamStart { .. }) {
        return None;
    }
    if !matches!(tokens.next()?.0, Event::DocumentStart { .. }) {
        return None;
    }
    let first = tokens.next()?;
    let lines: Vec<usize> = text.match_indices('\n').map(|(i, _)| i).collect();
    let yaml = (!json).then_some((text, lines.as_slice()));
    let root = node(&mut tokens, first, 0, yaml)?;
    if !matches!(tokens.next()?.0, Event::DocumentEnd { .. }) {
        return None;
    }
    // Trivy reads the first document; a second one could still make yaml.v3 fail.
    matches!(tokens.next()?.0, Event::StreamEnd { .. }).then_some(root)
}

fn tag_of(event: &Event) -> Option<Option<String>> {
    match event.tag() {
        None => Some(None),
        Some(tag) if tag.handle() == "!" => Some(Some(tag.suffix().to_string())),
        Some(_) => None,
    }
}

/// The node's line as yaml.v3 reports it: a tag or block scalar indicator can precede the
/// position granit reports, on an earlier line. `yaml` is the source for YAML, `None` for JSON.
fn node<'a>(
    tokens: &mut impl Iterator<Item = (Event<'a>, granit_parser::Span)>,
    (event, span): (Event<'a>, granit_parser::Span),
    depth: usize,
    yaml: Option<(&str, &[usize])>,
) -> Option<Located> {
    if depth > 64 {
        return None;
    }
    let json = yaml.is_none();
    let tag = tag_of(&event)?;
    if json && tag.is_some() {
        return None;
    }
    let block = matches!(&event, Event::Scalar { style, .. } if !style.is_plain()
        && !matches!(style, granit_parser::ScalarStyle::SingleQuoted { .. } | granit_parser::ScalarStyle::DoubleQuoted { .. }));
    let mut line = span.start.line();
    if let Some((text, newlines)) = yaml
        && (tag.is_some() || block)
    {
        let start = span.start.byte_offset()?;
        let before = text.get(..start)?;
        let found = match &tag {
            // An empty tagged node starts at its tag.
            Some(t) if text.get(start..)?.starts_with(&format!("!{t}")) => Some(start),
            Some(t) => before.rfind(&format!("!{t}")),
            None => before.rfind(['|', '>']),
        };
        let found = found?;
        line = newlines.partition_point(|&n| n < found) + 1;
    }
    let line = u32::try_from(line).ok()?;
    let (node, last) = match event {
        Event::Scalar { value, style, .. } => (
            Node::Scalar {
                text: value.into_owned(),
                plain: style.is_plain(),
                tag,
            },
            span.end.line(),
        ),
        Event::SequenceStart { .. } => {
            let mut items = Vec::new();
            loop {
                let next = tokens.next()?;
                if matches!(next.0, Event::SequenceEnd { .. }) {
                    break (Node::Seq(items, tag), next.1.end.line());
                }
                items.push(node(tokens, next, depth + 1, yaml)?);
            }
        }
        Event::MappingStart { .. } => {
            let mut items: Vec<(Located, Located)> = Vec::new();
            let mut keys = std::collections::BTreeSet::new();
            loop {
                let next = tokens.next()?;
                if matches!(next.0, Event::MappingEnd { .. }) {
                    break (Node::Map(items, tag), next.1.end.line());
                }
                let k = node(tokens, next, depth + 1, yaml)?;
                // yaml.v3 and json/v2 reject duplicate keys.
                if !keys.insert(key(&k)?) {
                    return None;
                }
                let next = tokens.next()?;
                items.push((k, node(tokens, next, depth + 1, yaml)?));
            }
        }
        _ => return None,
    };
    Some(Located {
        node,
        line,
        last: u32::try_from(last).ok()?,
    })
}

/// The string yaml.v3 decodes a mapping key to, or `None` for keys it rejects or nulls.
fn key(n: &Located) -> Option<String> {
    match &n.node {
        Node::Scalar {
            text,
            plain,
            tag: None,
        } => {
            if *plain && matches!(text.as_str(), "" | "~" | "null" | "Null" | "NULL") {
                return None;
            }
            Some(text.clone())
        }
        _ => None,
    }
}

// ---- properties (property.go) ----

#[derive(Clone, Debug)]
pub(super) enum V {
    Nil,
    Bool(bool),
    Int(i64),
    Float,
    Str(String),
    List(Vec<P>),
    Map(BTreeMap<String, P>),
}

#[derive(Clone, Debug)]
pub(super) struct P {
    pub v: V,
    pub start: u32,
    pub end: u32,
    /// The owning resource's logical ID, or empty inside an intrinsic function's arguments.
    pub logical: Rc<str>,
    pub unresolved: bool,
}

const FUNCTIONS: &[&str] = &[
    "Ref",
    "Fn::Base64",
    "Fn::Equals",
    "Fn::Join",
    "Fn::Split",
    "Fn::Sub",
    "Fn::FindInMap",
    "Fn::Select",
    "Fn::GetAtt",
    "Fn::GetAZs",
    "Fn::Cidr",
    "Fn::ImportValue",
    "Fn::If",
    "Fn::And",
    "Fn::Or",
    "Fn::Not",
    "Fn::Length",
    "Condition",
];

impl P {
    pub fn nil() -> P {
        P {
            v: V::Nil,
            start: 0,
            end: 0,
            logical: "".into(),
            unresolved: false,
        }
    }

    fn derive(&self, v: V) -> P {
        P { v, ..self.clone() }
    }

    /// The intrinsic function this map calls. Go picks a map's first key in random order, so a
    /// map mixing a function name with other keys is unpredictable.
    fn function(&self) -> Option<&str> {
        let V::Map(m) = &self.v else { return None };
        let mut names = m.keys().filter(|k| FUNCTIONS.contains(&k.as_str()));
        let name = names.next()?;
        if m.len() > 1 {
            give_up();
            return None;
        }
        Some(name)
    }

    pub fn is_nil(&self) -> bool {
        matches!(self.v, V::Nil)
    }

    fn as_map(&self) -> Option<&BTreeMap<String, P>> {
        match &self.v {
            V::Map(m) => Some(m),
            _ => None,
        }
    }
}

// ---- template (file_context.go, resource.go, parameter.go) ----

#[derive(Debug)]
pub(super) struct Resource {
    pub typ: String,
    pub id: Rc<str>,
    pub start: u32,
    pub end: u32,
    pub properties: BTreeMap<String, P>,
}

pub(super) struct Template {
    pub path: Rc<str>,
    pub text: String,
    pub resources: BTreeMap<String, Resource>,
    params: BTreeMap<String, P>,
    conditions: BTreeMap<String, P>,
    mappings: BTreeMap<String, BTreeMap<String, BTreeMap<String, P>>>,
    resolving: std::cell::RefCell<Vec<String>>,
}

fn scalar(text: &str, plain: bool, json: bool, quoted_json: bool) -> Option<V> {
    if json {
        if quoted_json {
            return Some(V::Str(text.into()));
        }
        return match text {
            "true" => Some(V::Bool(true)),
            "false" => Some(V::Bool(false)),
            // json/v2 decodes null into a nil slice, which Trivy treats as an empty list.
            "null" => Some(V::List(Vec::new())),
            _ => {
                if let Ok(n) = text.parse::<i64>() {
                    return Some(V::Int(n));
                }
                text.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map(|_| V::Float)
            }
        };
    }
    if !plain {
        return Some(V::Str(text.into()));
    }
    match text {
        "true" | "True" | "TRUE" => return Some(V::Bool(true)),
        "false" | "False" | "FALSE" => return Some(V::Bool(false)),
        "" | "~" | "null" | "Null" | "NULL" => return Some(V::Nil),
        _ => {}
    }
    let bytes = text.as_bytes();
    if matches!(bytes.first(), Some(b'+' | b'-' | b'.' | b'0'..=b'9')) {
        let digits = text.trim_start_matches(['+', '-']);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            // yaml.v3 parses with base 0; Trivy re-reads the text with Atoi.
            if digits.len() > 1 && digits.starts_with('0') || text.starts_with("+-") {
                return None;
            }
            return text.parse::<i64>().ok().map(V::Int);
        }
        static FLOAT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$")
                .unwrap()
        });
        if FLOAT.is_match(text) {
            return text
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(|_| V::Float);
        }
        // yaml.v3 resolves a valid date to a timestamp, which util.go leaves without a value.
        if date(text) {
            return Some(V::Nil);
        }
        // Other numbers, times and special floats.
        static AMBIGUOUS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(concat!(
                r"(?i)^[+-]?(?:0[xob]|\.(?:inf|nan)$|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}",
                r"|[0-9_]*\.?[0-9_]+(?:e[+-]?[0-9]+)?$|[0-9_]+\.(?:e[+-]?[0-9]+)?$)"
            ))
            .unwrap()
        });
        if AMBIGUOUS.is_match(text) {
            return None;
        }
    }
    Some(V::Str(text.into()))
}

/// A date yaml.v3 parses with layout `2006-1-2`.
fn date(text: &str) -> bool {
    let mut parts = text.split('-');
    let (Some(y), Some(m), Some(d), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let digits = |s: &str, max: usize| {
        !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_digit())
    };
    if y.len() != 4 || !digits(y, 4) || !digits(m, 2) || !digits(d, 2) {
        return false;
    }
    let (y, m, d): (u32, u32, u32) = (y.parse().unwrap(), m.parse().unwrap(), d.parse().unwrap());
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    (1..=12).contains(&m) && (1..=days[m as usize - 1]).contains(&d)
}

fn intrinsic(tag: &str) -> Option<&'static str> {
    let name = match tag {
        "Ref" => "Ref",
        "Condition" => "Condition",
        _ => FUNCTIONS
            .iter()
            .find(|f| f.strip_prefix("Fn::") == Some(tag))?,
    };
    Some(name)
}

/// One property from a located node, with yaml.v3's or x/json's lines.
fn property(n: &Located, json: bool) -> Option<P> {
    let (inner, line) = (&n.node, n.line);
    let end = if json { n.last } else { end_line(n) };
    let mut p = P {
        v: V::Nil,
        start: line,
        end,
        logical: "".into(),
        unresolved: false,
    };
    if let Some(tag) = inner.tag() {
        // util.go leaves a node with any other tag without a value.
        let Some(name) = intrinsic(tag) else {
            return Some(p);
        };
        // util.go rewrites a tagged node as a one-key map; the argument has no line.
        let arg = match inner {
            Node::Scalar { text, .. } => P {
                v: V::Str(text.clone()),
                start: 0,
                end: 0,
                ..P::nil()
            },
            Node::Seq(..) | Node::Map(..) => {
                let mut a = collection(inner, json)?;
                a.start = 0;
                a.end = end;
                a
            }
        };
        p.v = V::Map(BTreeMap::from([(name.to_string(), arg)]));
        return Some(p);
    }
    match inner {
        Node::Scalar { text, plain, .. } => {
            let quoted = !*plain;
            p.v = scalar(text, *plain, json, quoted)?;
            Some(p)
        }
        _ => {
            p.v = collection(inner, json)?.v;
            Some(p)
        }
    }
}

fn collection(n: &Node, json: bool) -> Option<P> {
    let v = match n {
        Node::Seq(items, _) => V::List(
            items
                .iter()
                .map(|i| property(i, json))
                .collect::<Option<_>>()?,
        ),
        Node::Map(items, _) => V::Map(
            items
                .iter()
                .map(|(k, v)| Some((key(k)?, property(v, json)?)))
                .collect::<Option<_>>()?,
        ),
        Node::Scalar { .. } => return None,
    };
    Some(P { v, ..P::nil() })
}

/// calculateEndLine: the line of the last descendant node.
fn end_line(n: &Located) -> u32 {
    match &n.node {
        Node::Seq(items, _) if !items.is_empty() => end_line(items.last().unwrap()),
        Node::Map(items, _) if !items.is_empty() => end_line(&items.last().unwrap().1),
        _ => n.line,
    }
}

fn entries(n: &Located) -> Option<&[(Located, Located)]> {
    match &n.node {
        Node::Map(items, None) => Some(items),
        _ => None,
    }
}

/// A scalar yaml.v3 decodes into a string field: its text, whatever its tag.
fn plain_string(n: &Located) -> Option<String> {
    match &n.node {
        Node::Scalar { text, plain, .. } => {
            if *plain
                && !matches!(
                    scalar(text, true, false, false)?,
                    V::Str(_) | V::Bool(_) | V::Int(_)
                )
            {
                return None;
            }
            Some(text.clone())
        }
        _ => None,
    }
}

/// A Mappings value as yaml.v3 or json decodes it into `any`: strings and lists of strings are
/// the only results FindInMap returns.
fn mapping_value(n: &Located, json: bool) -> Option<P> {
    if n.node.tag().is_some() {
        return None;
    }
    let p = property(n, json)?;
    match &p.v {
        V::Str(_) | V::Int(_) | V::Float | V::Bool(_) => Some(p),
        V::List(items) if items.iter().all(|i| matches!(i.v, V::Str(_))) => Some(p),
        _ => None,
    }
}

impl Template {
    fn parse(path: &str, text: &str) -> Option<Template> {
        let json = path.ends_with(".json");
        if json && serde_json::from_str::<serde::de::IgnoredAny>(text).is_err() {
            return None;
        }
        let root = syntax(text, json)?;
        let top = entries(&root)?;
        let mut t = Template {
            path: path.into(),
            text: text.into(),
            resources: BTreeMap::new(),
            params: BTreeMap::new(),
            conditions: BTreeMap::new(),
            mappings: BTreeMap::new(),
            resolving: Default::default(),
        };
        let keys: Vec<String> = top.iter().filter_map(|(k, _)| key(k)).collect();
        let has = |k: &str| keys.iter().any(|x| x == k);
        // Another of Trivy's detectors would read this file too.
        if has("$schema") || has("terraform_version") || has("apiVersion") && has("kind") {
            return None;
        }
        let mut found = false;
        for (k, v) in top {
            let k = key(k)?;
            // encoding/json matches the detector's field case-insensitively; json/v2 doesn't.
            if json && k != "Resources" && k.eq_ignore_ascii_case("resources") {
                return None;
            }
            match k.as_str() {
                "Resources" => {
                    found = true;
                    for (id, r) in entries(v)? {
                        let id = key(id)?;
                        let r = t.resource(&id, r, json)?;
                        t.resources.insert(id, r);
                    }
                }
                "Parameters" => {
                    for (name, p) in entries(v)? {
                        let mut default = P::nil();
                        let mut typed = false;
                        for (field, value) in entries(p)? {
                            match key(field)?.as_str() {
                                "Type" => {
                                    typed = matches!(
                                        plain_string(value)?.as_str(),
                                        "Boolean" | "Integer"
                                    )
                                }
                                "Default" => {
                                    default = property(value, json)?;
                                    if !matches!(
                                        default.v,
                                        V::Str(_) | V::Int(_) | V::Bool(_) | V::Nil
                                    ) || value.node.tag().is_some()
                                    {
                                        return None;
                                    }
                                }
                                _ => {}
                            }
                        }
                        // Without a default, Go types the nil value by the parameter's Type.
                        if typed && default.is_nil() {
                            return None;
                        }
                        t.params.insert(key(name)?, default);
                    }
                }
                "Conditions" => {
                    for (name, c) in entries(v)? {
                        t.conditions.insert(key(name)?, property(c, json)?);
                    }
                }
                "Mappings" => {
                    for (name, m) in entries(v)? {
                        let mut top = BTreeMap::new();
                        for (k1, inner) in entries(m)? {
                            let mut second = BTreeMap::new();
                            for (k2, value) in entries(inner)? {
                                second.insert(key(k2)?, mapping_value(value, json)?);
                            }
                            top.insert(key(k1)?, second);
                        }
                        t.mappings.insert(key(name)?, top);
                    }
                }
                // SAM's Globals change only Serverless resources, which go to Trivy, but
                // yaml.v3 must still decode them as resources.
                "Globals" => {
                    for (_, g) in entries(v)? {
                        entries(g)?;
                    }
                }
                _ => {}
            }
        }
        found.then_some(t)
    }

    fn resource(&self, id: &str, n: &Located, json: bool) -> Option<Resource> {
        let (line, last) = (n.line, n.last);
        let items = entries(n)?;
        // yaml.v3 locates a resource one line above its mapping, x/json at its brace.
        let (start, end) = if json {
            (line, last)
        } else {
            (line.checked_sub(1)?, end_line(n))
        };
        let logical: Rc<str> = id.into();
        let mut r = Resource {
            typ: String::new(),
            id: logical.clone(),
            start,
            end,
            properties: BTreeMap::new(),
        };
        for (k, v) in items {
            match key(k)?.as_str() {
                "Type" => {
                    if json && !matches!(v.node, Node::Scalar { plain: false, .. }) {
                        return None;
                    }
                    r.typ = plain_string(v)?;
                }
                "Properties" => {
                    let p = property(v, json)?;
                    let V::Map(m) = p.v else { return None };
                    for (name, mut prop) in m {
                        set_logical(&mut prop, &logical);
                        // stripNullProperties drops nil top-level properties.
                        if !prop.is_nil() {
                            r.properties.insert(name, prop);
                        }
                    }
                }
                _ => {}
            }
        }
        Some(r)
    }
}

/// setLogicalResource stops at function calls. Below a map that mixes a function name with
/// other keys, Go's map order decides, so those properties can't be reported.
/// inferBool: booleans, and the strings and integers Trivy reads as booleans.
fn infer_bool(v: &V) -> Option<bool> {
    match v {
        V::Bool(b) => Some(*b),
        V::Str(s) => match s.to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" => Some(true),
            "false" | "no" | "0" => Some(false),
            _ => None,
        },
        V::Int(1) => Some(true),
        V::Int(0) => Some(false),
        _ => None,
    }
}

/// A node as yaml.v3 decodes it into `any`: unknown tags read as plain values and dates as
/// times, which json.Marshal writes in RFC 3339.
fn any(n: &Located) -> Option<J> {
    Some(match &n.node {
        Node::Scalar { text, plain, tag } => {
            if tag.is_some() || !*plain {
                return Some(J::String(text.clone()));
            }
            if date(text) && text.len() == 10 {
                return Some(J::String(format!("{text}T00:00:00Z")));
            }
            match text.as_str() {
                "" | "~" | "null" | "Null" | "NULL" => J::Null,
                _ => match scalar(text, true, false, false)? {
                    V::Bool(b) => J::Bool(b),
                    V::Int(i) => i.into(),
                    V::Str(s) => J::String(s),
                    _ => return None,
                },
            }
        }
        Node::Seq(items, _) => J::Array(items.iter().map(any).collect::<Option<_>>()?),
        Node::Map(items, _) => J::Object(
            items
                .iter()
                .map(|(k, v)| Some((key(k)?, any(v)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

/// json.Marshal of decoded YAML: sorted keys. Go escapes HTML characters, which iamgo reads
/// back the same, but the policy text check rejects escapes, so leave those to Trivy.
fn go_json(v: &J) -> Option<String> {
    fn sorted(v: &J) -> J {
        match v {
            J::Object(m) => {
                let mut keys: Vec<_> = m.keys().collect();
                keys.sort();
                J::Object(
                    keys.into_iter()
                        .map(|k| (k.clone(), sorted(&m[k])))
                        .collect(),
                )
            }
            J::Array(items) => J::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    let text = serde_json::to_string(&sorted(v)).ok()?;
    if text.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        give_up();
        return None;
    }
    Some(text)
}

fn set_logical(p: &mut P, id: &Rc<str>) {
    p.logical = id.clone();
    let calls = match &p.v {
        V::Map(m) => m
            .keys()
            .any(|k| FUNCTIONS.contains(&k.as_str()))
            .then_some(m.len()),
        _ => None,
    };
    match (calls, &mut p.v) {
        (Some(1), _) => {}
        (Some(_), V::Map(m)) => {
            let random: Rc<str> = RANDOM.into();
            m.values_mut().for_each(|i| set_logical(i, &random));
        }
        (_, V::List(items)) => items.iter_mut().for_each(|i| set_logical(i, id)),
        (_, V::Map(m)) => m.values_mut().for_each(|i| set_logical(i, id)),
        _ => {}
    }
}

const RANDOM: &str = "\u{0}random";

// ---- intrinsic functions (intrinsics.go, fn_*.go) ----

const PSEUDO: &[(&str, &str)] = &[
    ("AWS::AccountId", "123456789012"),
    ("AWS::NoValue", ""),
    ("AWS::Partition", "aws"),
    ("AWS::Region", "eu-west-1"),
    ("AWS::StackId", "arn:aws:cloudformation:eu-west-1:stack/ID"),
    ("AWS::StackName", "cfsec-test-stack"),
    ("AWS::URLSuffix", "amazonaws.com"),
];
const NOTIFICATIONS: [&str; 2] = ["notification::arn::1", "notification::arn::2"];

impl Template {
    /// resolveValue: the property itself unless it calls a function, which may fail.
    pub fn resolve(&self, p: &P) -> P {
        self.resolve_at(p, false)
    }

    /// Resolution inside another function's arguments must not fail: Trivy would retry the
    /// failed argument differently on the enclosing function's next evaluation.
    fn nested(&self, p: &P) -> P {
        self.resolve_at(p, true)
    }

    fn resolve_at(&self, p: &P, nested: bool) -> P {
        if p.unresolved {
            return p.clone();
        }
        let Some(name) = p.function() else {
            return p.clone();
        };
        match self.call(name, p) {
            Some(r) => r,
            None => {
                if nested {
                    give_up();
                }
                P {
                    unresolved: true,
                    ..p.clone()
                }
            }
        }
    }

    fn arg<'a>(p: &'a P, name: &str) -> &'a P {
        &p.as_map().unwrap()[name]
    }

    /// The arguments of a list-valued function, as AsList reads them.
    fn args(&self, p: &P) -> Vec<P> {
        self.as_list(p)
    }

    fn call(&self, name: &str, p: &P) -> Option<P> {
        let arg = Self::arg(p, name);
        match name {
            "Ref" => {
                let V::Str(target) = &self.nested(arg).v else {
                    return None;
                };
                if target == "AWS::NotificationARNs" {
                    return Some(
                        p.derive(V::List(
                            NOTIFICATIONS
                                .iter()
                                .map(|s| P {
                                    v: V::Str((*s).into()),
                                    ..P::nil()
                                })
                                .collect(),
                        )),
                    );
                }
                if let Some((_, v)) = PSEUDO.iter().find(|(k, _)| k == target) {
                    return Some(p.derive(V::Str((*v).into())));
                }
                if let Some(default) = self.params.get(target) {
                    return Some(p.derive(default.v.clone()));
                }
                self.resources
                    .contains_key(target)
                    .then(|| p.derive(V::Str(target.clone())))
            }
            "Fn::Base64" => {
                use base64::Engine;
                let s = self.as_string(arg);
                Some(p.derive(V::Str(base64::engine::general_purpose::STANDARD.encode(s))))
            }
            "Fn::Equals" => {
                let a = self.args(arg);
                let [a, b] = a.as_slice() else { return None };
                let (a, b) = (self.nested(a), self.nested(b));
                Some(p.derive(V::Bool(self.equal_to_raw(&a, &b.v))))
            }
            "Fn::And" | "Fn::Or" => {
                let a = self.args(arg);
                if a.len() < 2 {
                    return None;
                }
                let values: Vec<bool> = a
                    .iter()
                    .map(|x| {
                        let r = self.nested(x);
                        matches!(r.v, V::Bool(true)) && !r.unresolved
                    })
                    .collect();
                let result = if name == "Fn::And" {
                    values.iter().all(|v| *v == values[0])
                } else {
                    values.contains(&true)
                };
                Some(p.derive(V::Bool(result)))
            }
            "Fn::Not" => {
                let a = self.args(arg);
                let [x] = a.as_slice() else { return None };
                match self.nested(x).v {
                    V::Bool(b) => Some(p.derive(V::Bool(!b))),
                    _ => None,
                }
            }
            "Fn::Join" => {
                let a = self.args(arg);
                let [joiner, items] = a.as_slice() else {
                    return None;
                };
                let joiner = self.as_string(joiner);
                let parts: Vec<String> = self
                    .as_list(items)
                    .iter()
                    .map(|i| self.as_string(&self.nested(i)))
                    .collect();
                Some(p.derive(V::Str(parts.join(&joiner))))
            }
            "Fn::Split" => {
                let a = self.args(arg);
                let [delimiter, value] = a.as_slice() else {
                    return None;
                };
                let (delimiter, value) = (self.as_string(delimiter), self.as_string(value));
                let parts: Vec<String> = if delimiter.is_empty() {
                    value.chars().map(String::from).collect()
                } else {
                    value.split(delimiter.as_str()).map(String::from).collect()
                };
                Some(p.derive(V::List(
                    parts.into_iter().map(|s| p.derive(V::Str(s))).collect(),
                )))
            }
            "Fn::Sub" => self.sub(p, arg),
            "Fn::FindInMap" => {
                let a = self.args(arg);
                if !(3..=4).contains(&a.len()) {
                    return None;
                }
                let found = self
                    .mappings
                    .get(&self.as_string(&a[0]))
                    .and_then(|m| m.get(&self.as_string(&a[1])))
                    .and_then(|m| m.get(&self.as_string(&a[2])));
                let value = match found {
                    Some(v) => v.v.clone(),
                    None => {
                        let default = a.get(3).and_then(|d| d.as_map()?.get("DefaultValue"));
                        match default.map(|d| &d.v) {
                            Some(v @ (V::Str(_) | V::List(_))) => v.clone(),
                            Some(V::Nil) | None => return None,
                            Some(_) => {
                                give_up();
                                return None;
                            }
                        }
                    }
                };
                match value {
                    V::Str(s) => Some(p.derive(V::Str(s))),
                    V::List(items) => {
                        let mut out = Vec::new();
                        for i in items {
                            let V::Str(s) = i.v else {
                                give_up();
                                return None;
                            };
                            out.push(p.derive(V::Str(s)));
                        }
                        Some(p.derive(V::List(out)))
                    }
                    _ => None,
                }
            }
            "Fn::Select" => {
                let a = self.args(arg);
                let [index, list] = a.as_slice() else {
                    return None;
                };
                let index = self.nested(index);
                let i = match &index.v {
                    V::Int(i) => *i,
                    V::Str(s) => s.parse::<i64>().ok()?,
                    V::Bool(b) => i64::from(*b),
                    _ => return None,
                };
                let list = self.nested(list);
                let V::List(items) = &list.v else { return None };
                let item = items.get(usize::try_from(i).ok()?)?;
                // Trivy returns the element itself, unresolved if it calls a function.
                if item.function().is_some() || item.unresolved {
                    give_up();
                }
                Some(item.clone())
            }
            "Fn::GetAtt" => {
                let parts: Vec<String> = match &arg.v {
                    V::Str(s) => s.split('.').map(String::from).collect(),
                    V::List(items) => items.iter().map(|i| self.as_string(i)).collect(),
                    _ => match &self.nested(arg).v {
                        V::Str(s) => s.split('.').map(String::from).collect(),
                        _ => return None,
                    },
                };
                let [logical, attribute] = parts.as_slice() else {
                    return None;
                };
                let Some(r) = self.resources.get(logical) else {
                    return Some(p.derive(V::Str(String::new())));
                };
                let found = self.resource_property(r, attribute);
                if found.function().is_some() || found.unresolved {
                    give_up();
                    return None;
                }
                if found.is_nil() {
                    return Some(p.derive(V::Str(r.id.to_string())));
                }
                Some(p.derive(found.v))
            }
            "Fn::GetAZs" => Some(
                p.derive(V::List(
                    (0..3)
                        .map(|_| p.derive(V::Str("us-east-1a".into())))
                        .collect(),
                )),
            ),
            "Fn::If" => {
                let a = self.args(arg);
                let [condition, yes, no] = a.as_slice() else {
                    return None;
                };
                let condition = self.nested(condition);
                let (yes, no) = (self.nested(yes), self.nested(no));
                let met = match &condition.v {
                    V::Bool(b) => *b,
                    V::Str(name) => match self.conditions.get(name) {
                        Some(c) if c.function().is_some() => {
                            matches!(self.condition(name, c).map(|c| c.v), Some(V::Bool(true)))
                        }
                        _ => false,
                    },
                    _ => false,
                };
                Some(if met { yes } else { no })
            }
            "Condition" => {
                let V::Str(name) = &arg.v else { return None };
                let c = self.conditions.get(name)?;
                self.condition(name, c)
            }
            "Fn::Length" => match &arg.v {
                V::List(items) => Some(p.derive(V::Int(items.len() as i64))),
                V::Map(_) => match self.nested(arg).v {
                    V::List(items) => Some(p.derive(V::Int(items.len() as i64))),
                    _ => None,
                },
                _ => None,
            },
            // Fn::ImportValue is always unresolved; Fn::Cidr needs Go's subnet arithmetic.
            "Fn::ImportValue" => None,
            _ => {
                give_up();
                None
            }
        }
    }

    fn condition(&self, name: &str, c: &P) -> Option<P> {
        if self.resolving.borrow().iter().any(|n| n == name) {
            give_up();
            return None;
        }
        self.resolving.borrow_mut().push(name.into());
        let r = self.nested(c);
        self.resolving.borrow_mut().pop();
        (!r.unresolved).then_some(r)
    }

    fn sub(&self, p: &P, arg: &P) -> Option<P> {
        match &self.nested(arg).v {
            V::Str(s) => {
                let mut s = s.clone();
                for (k, v) in PSEUDO {
                    s = s.replace(&format!("${{{k}}}"), v);
                }
                s = s.replace(
                    "${AWS::NotificationARNs}",
                    &format!("[{}]", NOTIFICATIONS.join(" ")),
                );
                Some(p.derive(V::Str(s)))
            }
            V::List(items) => {
                let [template, vars] = items.as_slice() else {
                    return None;
                };
                let mut s = self.as_string(template);
                let Some(vars) = vars.as_map().filter(|_| vars.function().is_none()) else {
                    give_up();
                    return None;
                };
                for (k, v) in vars {
                    let replacement = match &v.v {
                        V::Map(_) => {
                            let r = self.nested(v);
                            self.as_string(&r)
                        }
                        V::Str(s) => s.clone(),
                        V::Int(i) => i.to_string(),
                        V::Bool(b) => b.to_string(),
                        V::List(items) => format!(
                            "[{}]",
                            items
                                .iter()
                                .map(|i| match &i.v {
                                    V::Str(s) => s.clone(),
                                    V::Int(n) => n.to_string(),
                                    _ => String::new(),
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        _ => "[failed to resolve]".into(),
                    };
                    // Go applies the variables in random order.
                    if replacement.contains("${") {
                        give_up();
                        return None;
                    }
                    s = s.replace(&format!("${{{k}}}"), &replacement);
                }
                Some(p.derive(V::Str(s)))
            }
            _ => None,
        }
    }

    // ---- typed reads (property_helpers.go) ----

    pub fn as_string(&self, p: &P) -> String {
        match self.resolve(p).v {
            V::Str(s) => s,
            _ => String::new(),
        }
    }

    pub fn as_list(&self, p: &P) -> Vec<P> {
        let r = self.resolve(p);
        if r.unresolved {
            return Vec::new();
        }
        match r.v {
            V::List(items) => items,
            _ => Vec::new(),
        }
    }

    /// EqualTo(raw): Go compares by the argument's dynamic type.
    fn equal_to_raw(&self, p: &P, raw: &V) -> bool {
        if p.unresolved {
            return false;
        }
        match raw {
            V::Str(s) => match &p.v {
                V::Str(a) => a == s,
                V::Int(a) => s.parse::<i64>().is_ok_and(|b| *a == b),
                _ => false,
            },
            V::Bool(b) => matches!(&p.v, V::Bool(a) if a == b),
            V::Int(b) => matches!(&p.v, V::Int(a) if a == b),
            _ => false,
        }
    }

    /// Resource.GetProperty.
    pub fn resource_property(&self, r: &Resource, path: &str) -> P {
        let (first, rest) = match path.split_once('.') {
            Some((a, b)) => (a, Some(b)),
            None => (path, None),
        };
        let Some(p) = r.properties.get(first) else {
            return P::nil();
        };
        match rest {
            None => self.resolve(p),
            Some(rest) => self.property(p, rest).unwrap_or_else(P::nil),
        }
    }

    /// Property.GetProperty, including its quirk of returning the map itself for a missing key.
    pub fn property(&self, p: &P, path: &str) -> Option<P> {
        let (first, rest) = match path.split_once('.') {
            Some((a, b)) => (a, Some(b)),
            None => (path, None),
        };
        let p = self.resolve(p);
        if !p.unresolved && !matches!(p.v, V::Map(_)) {
            return None;
        }
        let found = match &p.v {
            V::Map(m) => m.get(first).cloned().unwrap_or_else(|| p.clone()),
            _ => p.clone(),
        };
        let Some(rest) = rest else {
            return Some(found);
        };
        match self.property(&found, rest) {
            Some(nested) if nested.function().is_some() => Some(self.resolve(&nested)),
            Some(nested) => Some(nested),
            None => Some(P::nil()),
        }
    }

    pub fn meta(&self, p: &P) -> Meta {
        if &*p.logical == RANDOM {
            give_up();
        }
        // An absent property (Go's `&Property{}`) has no file.
        let absent = p.start == 0 && p.is_nil() && p.logical.is_empty();
        Meta {
            file: if absent { "".into() } else { self.path.clone() },
            start: p.start,
            root: p.logical.clone(),
            managed: true,
            unresolvable: false,
        }
    }

    pub fn resource_meta(&self, r: &Resource) -> Meta {
        let file = &self.path;
        let root = if r.start == r.end {
            format!("{file}:{}", r.start)
        } else {
            format!("{file}:{}-{}", r.start, r.end)
        };
        Meta {
            file: self.path.clone(),
            start: r.start,
            root: root.into(),
            managed: true,
            unresolvable: false,
        }
    }

    fn value(&self, meta: Meta, unresolved: bool, v: J) -> J {
        if unresolved {
            return meta.unresolved().val(match v {
                J::Bool(_) => J::Bool(false),
                J::Number(_) => 0.into(),
                _ => "".into(),
            });
        }
        meta.val(v)
    }

    /// The value a typed getter reads. A nested path ends in the unresolved property, which
    /// reads as missing when its function fails the first time; `None` then.
    fn typed(&self, prop: &P) -> Option<P> {
        if prop.unresolved || prop.function().is_none() {
            return Some(prop.clone());
        }
        let r = self.resolve(prop);
        (!r.unresolved).then_some(P {
            start: prop.start,
            logical: prop.logical.clone(),
            ..r
        })
    }

    /// Resource.GetStringProperty.
    pub fn r_string(&self, r: &Resource, path: &str, def: &str) -> J {
        let Some(prop) = self.typed(&self.resource_property(r, path)) else {
            return self.resource_meta(r).val(def);
        };
        match &prop.v {
            _ if prop.unresolved => self.value(self.meta(&prop), true, "".into()),
            V::Str(s) => self.meta(&prop).val(s.as_str()),
            _ => self.resource_meta(r).val(def),
        }
    }

    /// Resource.GetBoolProperty, inferring booleans from strings and integers.
    pub fn r_bool(&self, r: &Resource, path: &str, def: bool) -> J {
        let Some(prop) = self.typed(&self.resource_property(r, path)) else {
            return self.resource_meta(r).val(def);
        };
        if prop.unresolved {
            return self.value(self.meta(&prop), true, false.into());
        }
        match infer_bool(&prop.v) {
            Some(b) => self.meta(&prop).val(b),
            None => self.resource_meta(r).val(def),
        }
    }

    /// Resource.GetIntProperty.
    pub fn r_int(&self, r: &Resource, path: &str, def: i64) -> J {
        let Some(prop) = self.typed(&self.resource_property(r, path)) else {
            return self.resource_meta(r).val(def);
        };
        match prop.v {
            _ if prop.unresolved => self.value(self.meta(&prop), true, 0.into()),
            V::Int(i) => self.meta(&prop).val(i),
            _ => self.resource_meta(r).val(def),
        }
    }

    /// Property.GetStringProperty. A failing function reads as the default the first time.
    pub fn p_string(&self, p: &P, path: &str, def: &str) -> J {
        if p.unresolved {
            return self.value(self.meta(p), true, "".into());
        }
        let Some(prop) = self.property(p, path) else {
            return self.meta(p).val(def);
        };
        match self.resolve(&prop).v {
            V::Str(s) if !self.resolve(&prop).unresolved => self.meta(&prop).val(s),
            _ => self.meta(p).val(def),
        }
    }

    /// Property.GetBoolProperty.
    pub fn p_bool(&self, p: &P, path: &str, def: bool) -> J {
        if p.unresolved {
            return self.value(self.meta(p), true, false.into());
        }
        let Some(prop) = self.property(p, path) else {
            return self.meta(p).val(def);
        };
        let prop = self.resolve(&prop);
        if prop.unresolved {
            return self.value(self.meta(&prop), true, false.into());
        }
        match infer_bool(&prop.v) {
            Some(b) => self.meta(&prop).val(b),
            None => self.meta(p).val(def),
        }
    }

    /// ConvertTo(Int) on a property as read, then IsInt: conversion looks at the unresolved
    /// type, so a function yielding a numeric string stays unconverted.
    pub fn convert_int(&self, p: &P) -> Option<J> {
        let value = match &p.v {
            _ if p.unresolved => return None,
            V::Int(i) => *i,
            V::Str(s) => s.parse::<i64>().ok()?,
            V::Bool(b) => i64::from(*b),
            V::Map(_) => match self.resolve(p) {
                P {
                    v: V::Int(i),
                    unresolved: false,
                    ..
                } => i,
                _ => return None,
            },
            _ => return None,
        };
        Some(self.meta(p).val(value))
    }

    /// ConvertTo(String) then IsString.
    pub fn convert_string(&self, p: &P) -> Option<J> {
        let value = match &p.v {
            _ if p.unresolved => return None,
            V::Str(s) => s.clone(),
            V::Int(i) => i.to_string(),
            V::Bool(b) => b.to_string(),
            V::List(items) => {
                let parts: Vec<String> = items.iter().map(|i| self.as_string(i)).collect();
                format!("[{}]", parts.join(", "))
            }
            V::Map(_) => match self.resolve(p) {
                P {
                    v: V::Str(s),
                    unresolved: false,
                    ..
                } => s,
                _ => return None,
            },
            _ => return None,
        };
        Some(self.meta(p).val(value))
    }

    /// GetJsonBytes for a policy document, parsed as iamgo would; `None` when Trivy skips it.
    pub fn document(&self, p: &P, text: &str) -> Option<super::aws::Document> {
        let lines: Vec<&str> = text.split('\n').collect();
        let (start, end) = (p.start as usize, p.end as usize);
        let slice = if end > lines.len() {
            lines.clone()
        } else {
            lines.get(start.checked_sub(1)?..end)?.to_vec()
        };
        let json = if self.path.ends_with(".json") {
            let joined = slice.join(" ");
            serde_json::from_str::<J>(&joined).ok()?;
            joined
        } else {
            let margin = slice.first()?.len() - slice.first()?.trim_start_matches(' ').len();
            let body: Vec<&str> = slice
                .iter()
                .map(|l| if l.len() >= margin { &l[margin..] } else { l })
                .collect();
            let Some(value) = syntax(&body.join("\n"), false).and_then(|n| any(&n)) else {
                give_up();
                return None;
            };
            go_json(&value)?
        };
        super::aws::parse_document(&json).ok()
    }

    pub fn by_type<'a>(&'a self, typ: &'a str) -> impl Iterator<Item = &'a Resource> + 'a {
        self.resources.values().filter(move |r| r.typ == typ)
    }
}

#[cfg(test)]
mod tests {
    use super::decode;
    use serde_json::Value as J;

    fn bucket(state: &J) -> &J {
        &state["aws"]["s3"]["buckets"][0]
    }

    #[test]
    fn intrinsics_follow_trivy() {
        let t = |props: &str| {
            let text = format!(
                "Parameters:\n  Name: {{Type: String, Default: logs}}\n  Free: {{Type: String}}\nConditions:\n  On: !Equals [a, a]\n  Off: !Equals [a, b]\nMappings:\n  M: {{eu-west-1: {{Name: mapped}}}}\nResources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: {props}\n"
            );
            bucket(&decode("t.yaml", &text).unwrap())["name"].clone()
        };
        assert_eq!(t("!Ref Name")["value"], "logs");
        assert_eq!(t("!Sub '${AWS::Region}-x'")["value"], "eu-west-1-x");
        // String Sub replaces pseudo parameters only.
        assert_eq!(t("!Sub '${Name}-x'")["value"], "${Name}-x");
        assert_eq!(
            t("!Join ['-', [a, !Ref AWS::AccountId]]")["value"],
            "a-123456789012"
        );
        assert_eq!(t("!If [On, yes, no]")["value"], "yes");
        assert_eq!(t("!If [Off, yes, no]")["value"], "no");
        // Trivy's Fn::And is true when all operands agree.
        assert_eq!(
            t("!If [!And [!Condition Off, !Condition Off], yes, no]")["value"],
            "yes"
        );
        assert_eq!(
            t("!FindInMap [M, !Ref AWS::Region, Name]")["value"],
            "mapped"
        );
        assert_eq!(t("!Select [1, [a, b]]")["value"], "b");
        assert_eq!(t("!GetAtt B.Arn")["value"], "B");
        // A parameter without a default reads as missing; an import is unresolvable.
        assert_eq!(t("!Ref Free")["startline"], 10);
        assert_eq!(t("!ImportValue X")["unresolvable"], true);
        // A failure inside another function's arguments could resolve differently on retry.
        let declined = |props: &str| {
            let text = format!(
                "Resources:\n  B:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: {props}\n"
            );
            decode("t.yaml", &text).is_none()
        };
        assert!(declined("!Join ['-', [a, !ImportValue X]]"));
        assert!(declined("{Ref: X, Other: 1}"));
        assert!(!declined("!Join ['-', [a, b]]"));
    }

    #[test]
    fn locations_follow_yaml_v3_and_x_json() {
        let yaml = "Resources:\n  I:\n    Type: AWS::EC2::Instance\n    Properties:\n      UserData: !Base64\n        Fn::Sub: |-\n          echo hi\n";
        let state = decode("t.yaml", yaml).unwrap();
        let instance = &state["aws"]["ec2"]["instances"][0];
        // The tag's line, and a resource ending at the block scalar's indicator.
        assert_eq!(instance["userdata"]["startline"], 5);
        assert_eq!(instance["__defsec_metadata"]["resource"], "t.yaml:2-6");
        let json = r#"{"Resources": {
  "B": {"Type": "AWS::S3::Bucket",
        "Properties": {"BucketName": "x", "Tags": null}}
}}"#;
        let state = decode("t.json", json).unwrap();
        assert_eq!(
            bucket(&state)["__defsec_metadata"]["resource"],
            "t.json:2-3"
        );
        assert_eq!(bucket(&state)["name"]["startline"], 3);
    }

    #[test]
    fn absent_properties_have_no_location() {
        let text = "Resources:\n  T:\n    Type: AWS::DynamoDB::Table\n  U:\n    Type: AWS::DynamoDB::Table\n    Properties:\n      SSESpecification: {SSEEnabled: true}\n";
        let state = decode("t.yaml", text).unwrap();
        let tables = &state["aws"]["dynamodb"]["tables"];
        // Trivy reports the missing specification unlocated; the present one at its line.
        assert_eq!(tables[0]["serversideencryption"]["enabled"]["filepath"], "");
        assert_eq!(tables[0]["serversideencryption"]["enabled"]["startline"], 0);
        assert_eq!(tables[1]["serversideencryption"]["enabled"]["startline"], 7);
        assert_eq!(tables[1]["serversideencryption"]["enabled"]["value"], true);
    }

    #[test]
    fn declines_what_trivy_reads_differently() {
        let base = "Resources:\n  B:\n    Type: AWS::S3::Bucket\n";
        assert!(decode("t.yaml", base).is_some());
        for text in [
            // An unported adapter, other detectors, multiple documents and inline ignores.
            format!("{base}  D:\n    Type: AWS::ECS::Cluster\n"),
            format!("apiVersion: v1\nkind: Pod\n{base}"),
            format!("{base}---\n{base}"),
            format!("{base}    # trivy:ignore:AWS-0086\n"),
            // Anchors, duplicate keys and Serverless resources.
            format!("{base}    Properties: &p {{BucketName: x}}\n"),
            format!("{base}  B:\n    Type: AWS::S3::Bucket\n"),
            format!("{base}  F:\n    Type: AWS::Serverless::Function\n"),
        ] {
            assert!(decode("t.yaml", &text).is_none(), "{text}");
        }
        // json/v2 is case-sensitive; the detector isn't.
        assert!(decode("t.json", r#"{"resources": {}, "Resources": {}}"#).is_none());
        // A null Resources isn't CloudFormation to Trivy.
        assert!(decode("t.yaml", "Resources:\n").is_none());
    }

    /// Dump Rust's state for each template under `PAIKATA_CFN_ROOT` to `PAIKATA_CFN_OUT`, to
    /// compare with Trivy's adapted state (cfndump).
    #[test]
    #[ignore]
    fn dump_states() {
        let root = std::path::PathBuf::from(std::env::var("PAIKATA_CFN_ROOT").unwrap());
        let mut out = serde_json::Map::new();
        let mut pending = vec![root.clone()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_symlink() {
                    continue;
                }
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                let rel = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .to_string();
                if !(rel.ends_with(".yaml") || rel.ends_with(".yml") || rel.ends_with(".json")) {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let state = super::decode(&rel, &text).unwrap_or(serde_json::Value::Null);
                out.insert(rel, state);
            }
        }
        std::fs::write(
            std::env::var("PAIKATA_CFN_OUT").unwrap(),
            serde_json::to_string(&out).unwrap(),
        )
        .unwrap();
    }
}
