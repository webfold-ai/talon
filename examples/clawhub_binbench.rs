//! ClawHub CountLM benchmark — reads preprocessed binary records (Python decoded
//! \uXXXX properly). Single fold per class, batch scan. The binary format:
//!   [slug_len:u32][slug:bytes][label_len:u32][label:bytes]
//!   [md_len:u32][md:bytes][n_bundles:u32]
//!   for each bundle: [path_len:u32][path:bytes][content_len:u32][content:bytes]
//!
//! Run:
//!   cargo run --release --example clawhub_binbench -p sangsec -- /tmp/clawhub_data.bin [--order=N]

use modelfold::CountLM;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

struct Skill {
    md: Vec<u8>,
    bundles: Vec<Vec<u8>>,
    label: String,
}

#[derive(Default)]
struct Scanner {
    benign: Option<modelfold::countlm::Reader>,
    malicious: Option<modelfold::countlm::Reader>,
    background: Option<modelfold::countlm::Reader>,
    order: usize,
}

impl Scanner {
    fn new(order: usize) -> Self {
        Self {
            order,
            ..Default::default()
        }
    }

    fn train(&mut self, skills: &[Skill]) {
        let mut benign_lm = CountLM::new(self.order);
        let mut mal_lm = CountLM::new(self.order);
        let mut bg_lm = CountLM::new(self.order);

        for skill in skills {
            let bytes = &skill.md;
            if !bytes.is_empty() {
                match skill.label.as_str() {
                    "benign" => benign_lm.fold(bytes),
                    "malicious" => mal_lm.fold(bytes),
                    _ => {}
                }
                bg_lm.fold(bytes);
            }
            for b in &skill.bundles {
                match skill.label.as_str() {
                    "benign" => benign_lm.fold(b),
                    "malicious" => mal_lm.fold(b),
                    _ => {}
                }
                bg_lm.fold(b);
            }
        }

        self.benign = Some(benign_lm.reader());
        self.malicious = Some(mal_lm.reader());
        self.background = Some(bg_lm.reader());
    }

    fn scan(&self, md: &[u8], bundles: &[Vec<u8>], label: &str) -> bool {
        let bg = self.background.as_ref().unwrap();
        let ben = self.benign.as_ref().unwrap();
        let mal = self.malicious.as_ref().unwrap();

        let mut total_ben = 0.0;
        let mut total_mal = 0.0;
        let mut total_bg = 0.0;
        let mut n = 0u64;

        if !md.is_empty() {
            total_ben += ben.bits_per_byte(md);
            total_mal += mal.bits_per_byte(md);
            total_bg += bg.bits_per_byte(md);
            n += 1;
        }
        for b in bundles {
            if !b.is_empty() {
                total_ben += ben.bits_per_byte(b);
                total_mal += mal.bits_per_byte(b);
                total_bg += bg.bits_per_byte(b);
                n += 1;
            }
        }
        if n == 0 {
            return label == "benign";
        }

        let avg_ben = total_ben / n as f64;
        let avg_mal = total_mal / n as f64;
        let avg_bg = total_bg / n as f64;
        let delta_ben = avg_ben - avg_bg;
        let delta_mal = avg_mal - avg_bg;

        if delta_mal < delta_ben - 0.1 {
            true
        } else {
            false
        }
    }
}

fn read_skills(path: &Path) -> Vec<Skill> {
    let data = fs::read(path).unwrap_or_else(|e| {
        eprintln!("read {}: {}", path.display(), e);
        std::process::exit(1);
    });
    let mut skills = Vec::new();
    let mut pos = 0usize;

    while pos + 4 <= data.len() {
        let read_u32 = |p: usize| -> u32 { u32::from_le_bytes(data[p..p + 4].try_into().unwrap()) };

        let slug_len = read_u32(pos) as usize;
        pos += 4;
        pos += slug_len; // skip slug
        let label_len = read_u32(pos) as usize;
        pos += 4;
        let label = std::str::from_utf8(&data[pos..pos + label_len])
            .unwrap_or("benign")
            .to_string();
        pos += label_len;
        let md_len = read_u32(pos) as usize;
        pos += 4;
        let md = data[pos..pos + md_len].to_vec();
        pos += md_len;
        let n_bundles = read_u32(pos) as usize;
        pos += 4;
        let mut bundles = Vec::new();
        for _ in 0..n_bundles {
            let path_len = read_u32(pos) as usize;
            pos += 4;
            pos += path_len;
            let content_len = read_u32(pos) as usize;
            pos += 4;
            bundles.push(data[pos..pos + content_len].to_vec());
            pos += content_len;
        }
        skills.push(Skill { md, bundles, label });
    }
    skills
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: clawhub_binbench <data.bin> [--order=N]");
        std::process::exit(1);
    }
    let order: usize = args
        .iter()
        .filter_map(|a| {
            if a.starts_with("--order=") {
                a.strip_prefix("--order=").and_then(|s| s.parse().ok())
            } else {
                None
            }
        })
        .next()
        .unwrap_or(6);
    let path = Path::new(&args[1]);

    println!("=== ClawHub CountLM (preprocessed binary) ===");
    println!("  dataset: {}", path.display());
    println!("  order: {}", order);

    let t0 = Instant::now();
    let skills = read_skills(path);
    println!(
        "  loaded {} skills in {:.2}s",
        skills.len(),
        t0.elapsed().as_secs_f64()
    );

    let mut ben = 0usize;
    let mut mal = 0usize;
    for s in &skills {
        match s.label.as_str() {
            "benign" => ben += 1,
            _ => mal += 1,
        }
    }
    println!("  {:5} benign, {:5} malicious/suspicious", ben, mal);

    // 80/20 split
    let mut train: Vec<Skill> = Vec::new();
    let mut test: Vec<Skill> = Vec::new();
    for (i, s) in skills.into_iter().enumerate() {
        if i % 5 == 0 {
            test.push(s);
        } else {
            train.push(s);
        }
    }
    println!("  train: {}, test: {}", train.len(), test.len());

    let t1 = Instant::now();
    let mut scanner = Scanner::new(order);
    scanner.train(&train);
    println!("  trained in {:.2}s", t1.elapsed().as_secs_f64());

    let t2 = Instant::now();
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut fn_ = 0usize;
    let mut tn = 0usize;

    for skill in &test {
        let is_malicious = scanner.scan(&skill.md, &skill.bundles, &skill.label);
        match (skill.label.as_str(), is_malicious) {
            ("malicious", true) => tp += 1,
            ("malicious", false) => fn_ += 1,
            ("benign", true) => fp += 1,
            ("benign", false) => tn += 1,
            _ => {}
        }
    }

    let t_scan = t2.elapsed().as_secs_f64();
    let total = tp + fp + fn_ + tn;
    let acc = 100.0 * (tp + tn) as f64 / total.max(1) as f64;
    let prec = 100.0 * tp as f64 / (tp + fp).max(1) as f64;
    let rec_ = 100.0 * tp as f64 / (tp + fn_).max(1) as f64;
    println!("  TP: {:5}  FN: {:5}  FP: {:5}  TN: {:5}", tp, fn_, fp, tn);
    println!("  Accuracy:  {:.1}%", acc);
    println!("  Precision: {:.1}%", prec);
    println!("  Recall:    {:.1}%", rec_);
    println!(
        "  Scan:      {:.2}s ({:.0} skills/s)",
        t_scan,
        test.len() as f64 / t_scan
    );
}
