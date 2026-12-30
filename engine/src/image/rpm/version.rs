//! knqyf263/go-rpm-version at 1815e1f1b790 (MIT, see version.LICENSE).
use std::cmp::Ordering;

pub(super) struct Version<'a> {
    epoch: i64,
    version: &'a str,
    release: &'a str,
}

impl<'a> Version<'a> {
    pub fn parse(raw: &'a str) -> Self {
        let (epoch, rest) = raw.split_once(':').map_or((0, raw), |(epoch, rest)| {
            (epoch.trim_start().parse().unwrap_or(0), rest)
        });
        let (version, release) = rest.split_once('-').unwrap_or((rest, ""));
        Self {
            epoch,
            version,
            release,
        }
    }

    pub fn normalized(&self) -> String {
        super::super::os::format_version(self.epoch.max(0) as u64, self.version, self.release)
    }

    pub fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| compare(self.version, other.version))
            .then_with(|| compare(self.release, other.release))
    }
}

fn compare(mut a: &str, mut b: &str) -> Ordering {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Segment<'a> {
        Tilde,
        End,
        Caret,
        Letters(&'a str),
        Number(usize, &'a str),
    }

    fn next<'a>(rest: &mut &'a str) -> Segment<'a> {
        let s =
            rest.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '~' && c != '^');
        let Some(&first) = s.as_bytes().first() else {
            return Segment::End;
        };
        if matches!(first, b'~' | b'^') {
            *rest = &s[1..];
            return if first == b'~' {
                Segment::Tilde
            } else {
                Segment::Caret
            };
        }
        let digits = first.is_ascii_digit();
        *rest = if digits {
            s.trim_start_matches(|c: char| c.is_ascii_digit())
        } else {
            s.trim_start_matches(|c: char| c.is_ascii_alphabetic())
        };
        let part = &s[..s.len() - rest.len()];
        if digits {
            let n = part.trim_start_matches('0');
            Segment::Number(n.len(), n)
        } else {
            Segment::Letters(part)
        }
    }

    loop {
        let x = next(&mut a);
        let y = next(&mut b);
        if x != y || x == Segment::End {
            return x.cmp(&y);
        }
    }
}

#[test]
fn rpm_order_and_fixed_version_spelling() {
    for pair in [
        "1~rc", "1", "1-1", "1-2", "1-10", "1^git", "1.a", "1.1", "1:0",
    ]
    .windows(2)
    {
        assert_eq!(
            Version::parse(pair[0]).cmp(&Version::parse(pair[1])),
            Ordering::Less
        );
    }
    assert_eq!(
        Version::parse("0:1+0001").cmp(&Version::parse("1.1")),
        Ordering::Equal
    );
    assert_eq!(Version::parse(" 002:3-4.el9").normalized(), "2:3-4.el9");
    assert_eq!(Version::parse("0:3-").normalized(), "3");
}
