//! Read one authorised Kubernetes List from stdin. No cluster credentials required.
use std::io::Read;

fn main() -> anyhow::Result<()> {
    let mut input = Vec::new();
    const LIMIT: u64 = 64 * 1024 * 1024;
    std::io::stdin().take(LIMIT + 1).read_to_end(&mut input)?;
    anyhow::ensure!(input.len() as u64 <= LIMIT, "inventory too large");
    let inventory = serde_json::from_slice(&input)?;
    let findings = talon::kubernetes::posture(&inventory).map_err(anyhow::Error::msg)?;
    serde_json::to_writer(std::io::stdout().lock(), &findings)?;
    Ok(())
}
