use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use flate2::read::GzDecoder;
use memchr::memmem;
use serde_json::{json, Value};
use tar::Archive;
use walkdir::WalkDir;

const BINARY_EXT: [&str; 6] = ["bin", "exe", "dll", "so", "o", "elf"];
const MAX_FILE: u64 = 256 * 1024 * 1024;
const MAX_DEPTH: u32 = 3;

struct Signature {
    name: &'static str,
    algo: &'static str,
    risk: &'static str,
    reason: &'static str,
    pattern: &'static [u8],
}

const fn sig(
    name: &'static str,
    algo: &'static str,
    risk: &'static str,
    reason: &'static str,
    pattern: &'static [u8],
) -> Signature {
    Signature { name, algo, risk, reason, pattern }
}

/// Known cryptographic constants and OpenSSL symbol names.
static SIGNATURES: [Signature; 14] = [
    sig("MD5 constants", "MD5", "HIGH", "MD5 round constants found",
        &[0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8]),
    sig("SHA-1 constants (big-endian)", "SHA-1", "HIGH", "SHA-1 round constants found",
        &[0x5a, 0x82, 0x79, 0x99, 0x6e, 0xd9, 0xeb, 0xa1]),
    sig("SHA-1 constants (little-endian)", "SHA-1", "HIGH", "SHA-1 round constants found",
        &[0x99, 0x79, 0x82, 0x5a, 0xa1, 0xeb, 0xd9, 0x6e]),
    sig("SHA-256 constants (big-endian)", "SHA-256", "LOW", "SHA-256 round constants found",
        &[0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91]),
    sig("SHA-256 constants (little-endian)", "SHA-256", "LOW", "SHA-256 round constants found",
        &[0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71]),
    sig("AES S-box", "AES", "LOW", "AES lookup table found",
        &[0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5]),
    sig("RSA OID", "RSA", "MEDIUM", "RSA identifier found, quantum-vulnerable",
        &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]),
    sig("OpenSSL symbol EVP_md5", "MD5", "HIGH", "Calls OpenSSL MD5", b"EVP_md5"),
    sig("OpenSSL symbol MD5_Init", "MD5", "HIGH", "Calls OpenSSL MD5", b"MD5_Init"),
    sig("OpenSSL symbol EVP_sha1", "SHA-1", "HIGH", "Calls OpenSSL SHA-1", b"EVP_sha1"),
    sig("OpenSSL symbol DES_ecb_encrypt", "DES", "HIGH", "Calls OpenSSL DES", b"DES_ecb_encrypt"),
    sig("OpenSSL symbol RC4_set_key", "RC4", "HIGH", "Calls OpenSSL RC4", b"RC4_set_key"),
    sig("OpenSSL symbol RSA_generate_key", "RSA", "MEDIUM",
        "Generates RSA keys, quantum-vulnerable", b"RSA_generate_key"),
    sig("OpenSSL symbol EVP_aes_256", "AES", "LOW", "Calls OpenSSL AES-256", b"EVP_aes_256"),
];

fn scan_bytes(location: &str, data: &[u8], findings: &mut Vec<Value>) {
    for s in SIGNATURES.iter() {
        if let Some(offset) = memmem::find(data, s.pattern) {
            findings.push(json!({
                "file": location,
                "offset": offset,
                "algorithm": s.algo,
                "evidence": s.name,
                "risk": s.risk,
                "reason": s.reason,
            }));
        }
    }
}

fn is_gzip(data: &[u8]) -> bool {
    data.len() > 2 && data[0] == 0x1f && data[1] == 0x8b
}

fn is_tar(data: &[u8]) -> bool {
    data.len() >= 512 && &data[257..262] == b"ustar"
}

/// ELF or Windows PE program, or a file with a typical binary extension.
fn looks_binary(name: &str, data: &[u8]) -> bool {
    if data.starts_with(&[0x7f, b'E', b'L', b'F']) || data.starts_with(b"MZ") {
        return true;
    }
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    BINARY_EXT.contains(&ext.as_str())
}

/// Walk a tar archive. Docker and OCI image archives are tars that contain one tar
/// (sometimes gzip-compressed) per layer, so this function calls itself for each layer.
fn scan_tar<R: Read>(reader: R, location: &str, depth: u32, findings: &mut Vec<Value>) {
    let mut archive = Archive::new(reader);
    let Ok(entries) = archive.entries() else { return };

    for entry in entries {
        let Ok(mut entry) = entry else { continue };
        if !entry.header().entry_type().is_file() || entry.size() > MAX_FILE {
            continue;
        }
        let name = entry
            .path()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();

        let mut data = Vec::new();
        if entry.read_to_end(&mut data).is_err() {
            continue;
        }
        if is_gzip(&data) {
            let mut unzipped = Vec::new();
            if GzDecoder::new(&data[..]).take(MAX_FILE).read_to_end(&mut unzipped).is_ok() {
                data = unzipped;
            }
        }

        let here = format!("{location}!{name}");
        if is_tar(&data) {
            if depth < MAX_DEPTH {
                scan_tar(&data[..], &here, depth + 1, findings);
            }
        } else if looks_binary(&name, &data) {
            scan_bytes(&here, &data, findings);
        }
    }
}

fn scan_path(path: &Path, findings: &mut Vec<Value>) {
    let name = path.to_string_lossy().to_string();
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();

    if ext == "tar" {
        if let Ok(file) = File::open(path) {
            scan_tar(file, &name, 0, findings);
        }
        return;
    }
    let Ok(data) = fs::read(path) else { return };
    if looks_binary(&name, &data) {
        scan_bytes(&name, &data, findings);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let target = args.get(1).map(String::as_str).unwrap_or(".");

    let walker = WalkDir::new(target)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir() && matches!(name.as_ref(), "target" | ".git" | "node_modules"))
        });

    let mut findings: Vec<Value> = Vec::new();
    for entry in walker.filter_map(Result::ok) {
        if entry.file_type().is_file() {
            scan_path(entry.path(), &mut findings);
        }
    }

    let json_text = serde_json::to_string_pretty(&findings).expect("findings are valid JSON");
    fs::write("binary_findings_rust.json", json_text)
        .expect("could not write binary_findings_rust.json");

    for f in &findings {
        println!(
            "[{}] {} @0x{:x}  {}  ({})  {}",
            f["risk"].as_str().unwrap_or(""),
            f["file"].as_str().unwrap_or(""),
            f["offset"].as_u64().unwrap_or(0),
            f["algorithm"].as_str().unwrap_or(""),
            f["evidence"].as_str().unwrap_or(""),
            f["reason"].as_str().unwrap_or("")
        );
    }
    println!("\nTotal findings: {} (saved to binary_findings_rust.json)", findings.len());
}