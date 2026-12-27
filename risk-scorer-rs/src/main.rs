use std::collections::BTreeMap;
use std::env;
use std::fs;

use serde_json::{json, Value};

/// How a weak or quantum-vulnerable algorithm is dangerous.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Class {
    /// Already broken or too weak today (MD5, SHA-1, DES, RC4, RSA-1024, old TLS).
    Classical,
    /// Key exchange or encryption that a quantum computer can break (RSA, ECDH).
    /// Attackers can record traffic now and decrypt it later: Harvest Now, Decrypt Later.
    QuantumKeyExchange,
    /// Signatures and certificates that a quantum computer can forge.
    QuantumSignature,
    /// AES, SHA-256, ChaCha20 and hybrid post-quantum key exchange.
    Safe,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::Classical => "broken today",
            Class::QuantumKeyExchange => "quantum-vulnerable (Harvest Now, Decrypt Later)",
            Class::QuantumSignature => "quantum-vulnerable (signature)",
            Class::Safe => "quantum-safe",
        }
    }

    fn weight(self) -> f64 {
        match self {
            Class::Classical => 1.0,
            Class::QuantumKeyExchange => 0.9,
            Class::QuantumSignature => 0.5,
            Class::Safe => 0.05,
        }
    }
}

struct Params {
    /// Years until a quantum computer that breaks RSA and ECC may exist.
    horizon: f64,
    /// Years the organisation needs to migrate to post-quantum cryptography.
    migration: f64,
}

struct Asset {
    pattern: String,
    name: String,
    tier: u32,
    data: String,
    retention: f64,
}

fn tier_factor(tier: u32) -> f64 {
    match tier {
        0 => 1.0,
        1 => 0.75,
        2 => 0.5,
        _ => 0.3,
    }
}

fn rating(score: f64) -> &'static str {
    if score >= 75.0 {
        "CRITICAL"
    } else if score >= 50.0 {
        "HIGH"
    } else if score >= 25.0 {
        "MEDIUM"
    } else {
        "LOW"
    }
}

fn classify(f: &Value) -> Class {
    let algo = f["algorithm"].as_str().unwrap_or("");
    let risk = f["risk"].as_str().unwrap_or("");
    let reason = f["reason"].as_str().unwrap_or("");
    let key_size = f["key_size"].as_u64().unwrap_or(0);
    let is_certificate = f.get("subject").is_some();

    let upper = algo.to_uppercase();
    if upper.contains("MLKEM") || upper.contains("ML-KEM") || upper.contains("KYBER") {
        return Class::Safe;
    }
    match algo {
        "MD5" | "SHA-1" | "DES" | "RC4" => Class::Classical,
        "ECDH" | "DH" => Class::QuantumKeyExchange,
        "RSA" | "ECC" => {
            let too_short = algo == "RSA" && ((key_size > 0 && key_size < 2048) || reason.contains("too short"));
            if too_short {
                Class::Classical
            } else if is_certificate {
                Class::QuantumSignature
            } else {
                Class::QuantumKeyExchange
            }
        }
        "AES" | "SHA-256" | "SHA-384" | "SHA-512" | "ChaCha20" => Class::Safe,
        a if a.starts_with("TLS") || a.starts_with("SSL") => {
            if risk == "HIGH" {
                Class::Classical
            } else {
                Class::Safe
            }
        }
        _ => match risk {
            "HIGH" => Class::Classical,
            "MEDIUM" => Class::QuantumSignature,
            _ => Class::Safe,
        },
    }
}

/// Score from 0 to 100: how urgent is this finding for this asset?
///
/// Quantum-vulnerable key exchange follows Mosca's idea: data is at risk if the years it must
/// stay secret plus the years needed to migrate reach the years until quantum computers arrive.
fn finding_score(class: Class, asset: &Asset, p: &Params) -> f64 {
    let time = match class {
        Class::Classical | Class::Safe => 1.0,
        Class::QuantumKeyExchange => ((asset.retention + p.migration) / p.horizon).min(1.0),
        Class::QuantumSignature => (p.migration / p.horizon).min(1.0),
    };
    let score = (100.0 * class.weight() * time * tier_factor(asset.tier)).min(100.0);
    (score * 10.0).round() / 10.0
}

fn recommendation(algo: &str, class: Class) -> &'static str {
    match (algo, class) {
        ("MD5" | "SHA-1", _) => "Replace with SHA-256 or SHA-3",
        ("DES" | "RC4", _) => "Replace with AES-256-GCM or ChaCha20-Poly1305",
        (_, Class::Classical) if algo == "RSA" => {
            "Replace the short RSA key: use hybrid X25519MLKEM768 for key exchange and ML-DSA or RSA-3072+ for signatures"
        }
        (_, Class::Classical) => "Move to a modern, supported protocol or algorithm",
        (_, Class::QuantumKeyExchange) => "Migrate to hybrid X25519MLKEM768 (ML-KEM-768) key exchange",
        (_, Class::QuantumSignature) => "Plan hybrid or ML-DSA certificates when your CA supports them",
        (_, Class::Safe) => "No action needed",
    }
}

fn load_assets(path: &str) -> Vec<Asset> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("Could not read the assets file {path}: {e}");
        std::process::exit(1);
    });
    let list: Vec<Value> = serde_json::from_str(&text).unwrap_or_else(|e| {
        eprintln!("The assets file is not valid JSON: {e}");
        std::process::exit(1);
    });
    list.iter()
        .map(|a| Asset {
            pattern: a["match"].as_str().unwrap_or("").to_lowercase(),
            name: a["asset"].as_str().unwrap_or("unnamed").to_string(),
            tier: a["tier"].as_u64().unwrap_or(2) as u32,
            data: a["data"].as_str().unwrap_or("").to_string(),
            retention: a["retention_years"].as_f64().unwrap_or(1.0),
        })
        .collect()
}

fn default_asset() -> Asset {
    Asset {
        pattern: String::new(),
        name: "Unclassified".to_string(),
        tier: 2,
        data: "unknown".to_string(),
        retention: 1.0,
    }
}

struct Scored {
    asset: usize, // index into the asset list (assets.len() means "unclassified")
    value: Value,
    score: f64,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut assets_path: Option<String> = None;
    let mut out = "risk_report.json".to_string();
    let mut params = Params { horizon: 15.0, migration: 3.0 };
    let mut inputs: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--assets" => {
                assets_path = args.get(i + 1).cloned();
                i += 2;
            }
            "--out" => {
                out = args.get(i + 1).cloned().unwrap_or(out);
                i += 2;
            }
            "--horizon" => {
                params.horizon = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(15.0);
                i += 2;
            }
            "--migration" => {
                params.migration = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(3.0);
                i += 2;
            }
            other => {
                inputs.push(other.to_string());
                i += 1;
            }
        }
    }
    if inputs.is_empty() {
        println!("Usage: risk-scorer-rs [--assets assets.json] [--out report.json] [--horizon 15] [--migration 3] findings.json ...");
        std::process::exit(1);
    }

    let mut assets = assets_path.as_deref().map(load_assets).unwrap_or_default();
    assets.push(default_asset());
    let unclassified = assets.len() - 1;

    let mut scored: Vec<Scored> = Vec::new();
    for path in &inputs {
        let Ok(text) = fs::read_to_string(path) else {
            eprintln!("Skipping {path}: could not read it");
            continue;
        };
        let Ok(findings) = serde_json::from_str::<Vec<Value>>(&text) else {
            eprintln!("Skipping {path}: not a JSON list of findings");
            continue;
        };
        for f in findings {
            let file = f["file"].as_str().unwrap_or("").replace('\\', "/").to_lowercase();
            let index = assets
                .iter()
                .position(|a| !a.pattern.is_empty() && file.contains(&a.pattern))
                .unwrap_or(unclassified);
            let class = classify(&f);
            let score = finding_score(class, &assets[index], &params);
            let value = json!({
                "file": f["file"],
                "line": f["line"],
                "algorithm": f["algorithm"],
                "class": class.label(),
                "score": score,
                "recommendation": recommendation(f["algorithm"].as_str().unwrap_or(""), class),
            });
            scored.push(Scored { asset: index, value, score });
        }
    }

    // group the findings by asset; the asset score is the score of its worst finding
    let mut groups: BTreeMap<usize, Vec<&Scored>> = BTreeMap::new();
    for s in &scored {
        groups.entry(s.asset).or_default().push(s);
    }
    let mut asset_rows: Vec<(f64, usize)> = groups
        .iter()
        .map(|(idx, items)| (items.iter().map(|s| s.score).fold(0.0, f64::max), *idx))
        .collect();
    asset_rows.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap());

    // Quantum Readiness Score: 100 minus the tier-weighted average asset risk
    let weight_sum: f64 = asset_rows.iter().map(|(_, idx)| tier_factor(assets[*idx].tier)).sum();
    let weighted: f64 = asset_rows.iter().map(|(score, idx)| score * tier_factor(assets[*idx].tier)).sum();
    let readiness = if weight_sum > 0.0 { 100.0 - weighted / weight_sum } else { 100.0 };
    let readiness = (readiness * 10.0).round() / 10.0;

    let mut report_assets: Vec<Value> = Vec::new();
    println!(
        "QUANTUM RISK REPORT (quantum computers in {} years, migration takes {} years)\n",
        params.horizon, params.migration
    );
    for (score, idx) in &asset_rows {
        let asset = &assets[*idx];
        let items = &groups[idx];
        let worst = items.iter().max_by(|a, b| a.score.partial_cmp(&b.score).unwrap()).unwrap();
        println!(
            "[{:<8}] {:>5.1}  {}  (tier {}, data kept {} years)  worst: {} - {}",
            rating(*score),
            score,
            asset.name,
            asset.tier,
            asset.retention,
            worst.value["algorithm"].as_str().unwrap_or(""),
            worst.value["class"].as_str().unwrap_or("")
        );
        let mut list: Vec<Value> = items.iter().map(|s| s.value.clone()).collect();
        list.sort_by(|a, b| b["score"].as_f64().partial_cmp(&a["score"].as_f64()).unwrap());
        report_assets.push(json!({
            "asset": asset.name,
            "tier": asset.tier,
            "data": asset.data,
            "retention_years": asset.retention,
            "score": score,
            "rating": rating(*score),
            "findings": list,
        }));
    }
    println!("\nQuantum Readiness Score: {readiness} / 100 (100 means fully ready)");

    let report = json!({
        "parameters": { "horizon_years": params.horizon, "migration_years": params.migration },
        "readiness_score": readiness,
        "assets": report_assets,
    });
    fs::write(&out, serde_json::to_string_pretty(&report).unwrap()).expect("could not write the report");
    println!("Report saved to {out}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(tier: u32, retention: f64) -> Asset {
        Asset { pattern: String::new(), name: "test".into(), tier, data: String::new(), retention }
    }

    fn params() -> Params {
        Params { horizon: 15.0, migration: 3.0 }
    }

    #[test]
    fn broken_hashes_and_ciphers_are_classical() {
        for algo in ["MD5", "SHA-1", "DES", "RC4"] {
            assert_eq!(classify(&json!({"algorithm": algo, "risk": "HIGH"})), Class::Classical);
        }
    }

    #[test]
    fn short_rsa_key_is_broken_but_long_rsa_is_only_quantum_vulnerable() {
        let short = json!({"algorithm": "RSA", "key_size": 1024, "risk": "HIGH"});
        let long = json!({"algorithm": "RSA", "key_size": 2048, "risk": "MEDIUM"});
        assert_eq!(classify(&short), Class::Classical);
        assert_eq!(classify(&long), Class::QuantumKeyExchange);
    }

    #[test]
    fn certificate_keys_are_signature_risks() {
        let cert = json!({"algorithm": "ECC", "risk": "MEDIUM", "subject": "CN=x"});
        assert_eq!(classify(&cert), Class::QuantumSignature);
    }

    #[test]
    fn hybrid_post_quantum_exchange_is_safe() {
        assert_eq!(classify(&json!({"algorithm": "X25519MLKEM768", "risk": "LOW"})), Class::Safe);
    }

    #[test]
    fn longer_retention_raises_the_quantum_score() {
        let short_lived = finding_score(Class::QuantumKeyExchange, &asset(0, 1.0), &params());
        let long_lived = finding_score(Class::QuantumKeyExchange, &asset(0, 12.0), &params());
        assert!(long_lived > short_lived);
    }

    #[test]
    fn more_critical_tier_raises_the_score() {
        let tier0 = finding_score(Class::Classical, &asset(0, 1.0), &params());
        let tier2 = finding_score(Class::Classical, &asset(2, 1.0), &params());
        assert!(tier0 > tier2);
    }

    #[test]
    fn retention_does_not_change_a_classical_weakness() {
        let a = finding_score(Class::Classical, &asset(1, 1.0), &params());
        let b = finding_score(Class::Classical, &asset(1, 20.0), &params());
        assert_eq!(a, b);
    }

    #[test]
    fn safe_findings_score_low_and_scores_stay_in_range() {
        let safe = finding_score(Class::Safe, &asset(0, 50.0), &params());
        assert!(safe < 25.0);
        let worst = finding_score(Class::Classical, &asset(0, 50.0), &params());
        assert!(worst <= 100.0);
    }
}