//! cargo build --release --bin talon-kube
//! cargo run --release --example paired_posture -- target/release/talon-kube kube-linter
//! Offline CLI wall time. Default rule sets differ. Only privileged-container
//! identities are compared. Outputs one JSON line per pair and Holm-adjusted
//! two-sided sign tests across prespecified workload sizes.
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command, time::Instant};

fn measure(exe: &str, path: &Path, upstream: bool, expected: &[String]) -> Result<u128> {
    let mut cmd = Command::new(exe);
    if upstream {
        cmd.args(["lint","--format","json"]).arg(path);
    } else {
        cmd.stdin(fs::File::open(path)?);
    }
    let now = Instant::now();
    let output = cmd.output()?;
    let elapsed = now.elapsed().as_nanos();
    ensure!(output.status.success() || upstream && output.status.code() == Some(1),
        "unexpected process status for {exe}: {}", output.status);
    let report: Value = serde_json::from_slice(&output.stdout)?;
    let rows = if upstream { &report["Reports"] } else { &report };
    let mut found = Vec::new();
    for row in rows.as_array().context("expected findings array")? {
        let name = if upstream {
            if row["Check"] != "privileged-container" { continue; }
            &row["Object"]["K8sObject"]["Name"]
        } else {
            if row["rule"] != "privileged" { continue; }
            &row["name"]
        };
        found.push(name.as_str().context("missing object name")?.to_owned());
    }
    found.sort();
    ensure!(found.as_slice() == expected, "privilege detection mismatch for {exe}");
    Ok(elapsed)
}

fn sign_p(wins: u32, losses: u32) -> f64 {
    let n = wins + losses;
    let mut mass = 1.0 / f64::from(1_u32 << n);
    let mut lower = mass;
    for i in 1..=wins.min(losses) {
        mass *= f64::from(n + 1 - i) / f64::from(i);
        lower += mass;
    }
    (2.0 * lower).min(1.0)
}

fn bench(dir: &Path, talon: &str, lint: &str) -> Result<()> {
    let mut results = Vec::new();
    for n in [10, 100, 1000] {
        let mut wins = 0;
        let mut losses = 0;
        for seed in 0..=20 {
            let mut expected = Vec::new();
            let mut objects = Vec::new();
            for i in 0..n {
                let name = format!("pod-{seed}-{i}");
                let privileged = (i+seed)%5 == 0;
                if privileged { expected.push(name.clone()); }
                objects.push(json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":"bench"},
                    "spec":{"containers":[{"name":"app","image":"example.invalid/test:1",
                        "securityContext":{"privileged":privileged}}]}}));
            }
            expected.sort();
            let list = dir.join("list.json");
            let yaml = dir.join("pods.yaml");
            fs::write(&yaml, objects.iter().map(Value::to_string).collect::<Vec<_>>().join("\n---\n"))?;
            fs::write(&list, serde_json::to_vec(&json!({"kind":"List","apiVersion":"v1","items":objects}))?)?;
            let a = || measure(talon,&list,false,&expected);
            let b = || measure(lint,&yaml,true,&expected);
            let (x,y) = if seed%2 == 0 { (a()?,b()?) } else { let y=b()?; (a()?,y) };
            if seed == 0 { continue; }
            wins += u32::from(x < y);
            losses += u32::from(y < x);
            println!("{}",json!({"pods":n,"seed":seed,"talon_ns":x,"kube_linter_ns":y}));
        }
        results.push((n,sign_p(wins,losses),wins,losses));
    }
    results.sort_by(|a,b| a.1.total_cmp(&b.1));
    let mut adjusted = 0_f64;
    for (i,(n,p,w,l)) in results.iter().enumerate() {
        adjusted = adjusted.max(p * (results.len()-i) as f64).min(1.0);
        println!("{}",json!({"pods":n,"wins":w,"losses":l,"p":p,"holm":adjusted}));
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let talon = args.next().context("expected talon-kube path")?;
    let lint = args.next().context("expected kube-linter path")?;
    let dir = std::env::temp_dir().join(format!("paired-posture-{}",std::process::id()));
    fs::create_dir(&dir)?;
    let result = bench(&dir,&talon,&lint);
    fs::remove_dir_all(dir)?;
    result
}

#[test]
fn sign_test_boundaries() {
    assert_eq!(sign_p(0,0),1.0);
    assert_eq!(sign_p(5,5),1.0);
    assert_eq!(sign_p(10,0),1.0/512.0);
}
