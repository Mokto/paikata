use std::time::{Duration, Instant};

fn main() -> anyhow::Result<()> {
    engine::check_scala_syntax(
        std::io::stdin().lock(),
        Instant::now() + Duration::from_secs(2),
    )
}
