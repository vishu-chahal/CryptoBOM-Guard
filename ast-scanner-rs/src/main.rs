use std::fs;
use std::path::Path;

use serde_json::{json, Value};
use tree_sitter::{Language, Node, Parser};
use walkdir::WalkDir;

#[derive(Clone, Copy, PartialEq)]
enum Lang {
    Python,
    Java,
    Go,
    Cpp,
    Js,
}

/// algorithm -> (risk, reason)
fn algo_info(algo: &str) -> (&'static str, &'static str) {
    match algo {
        "MD5" => ("HIGH", "Broken hash, collisions are easy"),
        "SHA-1" => ("HIGH", "Deprecated hash, collision attacks exist"),
        "DES" => ("HIGH", "Short key, can be brute-forced"),
        "RC4" => ("HIGH", "Broken stream cipher"),
        "RSA" => ("MEDIUM", "Quantum-vulnerable (Shor's algorithm)"),
        "ECC" => ("MEDIUM", "Quantum-vulnerable (Shor's algorithm)"),
        "AES" => ("LOW", "Safe if key is 256-bit"),
        "SHA-256" => ("LOW", "Safe for hashing today"),
        _ => ("LOW", "Unknown algorithm"),
    }
}

/// Turn a name such as "DESede/CBC/PKCS5Padding", "SHA-1" or "aes-256-gcm" into an algorithm.
fn algo_from_name(name: &str) -> Option<&'static str> {
    let lower = name.to_lowercase();
    let head = lower.split('/').next().unwrap_or("");
    match head {
        "md5" => Some("MD5"),
        "sha1" | "sha-1" => Some("SHA-1"),
        "sha256" | "sha-256" => Some("SHA-256"),
        "des" | "desede" | "3des" | "tripledes" => Some("DES"),
        "rc4" | "arc4" | "arcfour" => Some("RC4"),
        "rsa" => Some("RSA"),
        "ec" | "ecdsa" | "ecdh" => Some("ECC"),
        h if h.starts_with("aes") => Some("AES"),
        _ => None,
    }
}

struct Scan<'a> {
    src: &'a str,
    path: String,
    lang: Lang,
    findings: Vec<Value>,
}

impl<'a> Scan<'a> {
    fn text(&self, node: Node) -> &'a str {
        let bytes: &'a [u8] = self.src.as_bytes();
        node.utf8_text(bytes).unwrap_or("")
    }

    fn add(&mut self, node: Node, algo: &str, key_size: Option<u32>) {
        let (mut risk, reason) = algo_info(algo);
        let mut reason = reason.to_string();
        if algo == "RSA" {
            if let Some(bits) = key_size {
                if bits < 2048 {
                    risk = "HIGH";
                    reason = format!("RSA-{bits} is too short, also quantum-vulnerable");
                }
            }
        }
        self.findings.push(json!({
            "file": self.path,
            "line": node.start_position().row + 1,
            "algorithm": algo,
            "key_size": key_size,
            "risk": risk,
            "reason": reason,
        }));
    }

    fn string_value(&self, node: Node) -> Option<String> {
        match node.kind() {
            "string" | "string_literal" | "interpreted_string_literal" | "raw_string_literal" => {
                let t = self.text(node);
                Some(t.trim_matches(|c| c == '"' || c == '\'' || c == '`').to_string())
            }
            _ => None,
        }
    }

    fn int_value(&self, node: Node) -> Option<u32> {
        match node.kind() {
            "integer" | "decimal_integer_literal" | "number" | "number_literal" | "int_literal" => {
                self.text(node).replace('_', "").trim_end_matches(['l', 'L']).parse().ok()
            }
            _ => None,
        }
    }

    fn call_args<'t>(&self, call: Node<'t>) -> Vec<Node<'t>> {
        let mut out = Vec::new();
        if let Some(args) = call.child_by_field_name("arguments") {
            let mut cursor = args.walk();
            for child in args.named_children(&mut cursor) {
                if child.kind() != "comment" {
                    out.push(child);
                }
            }
        }
        out
    }

    /// hashlib.md5 / crypto.createHash / rsa.GenerateKey as a plain string.
    fn dotted(&self, node: Node) -> Option<String> {
        match node.kind() {
            "identifier" | "property_identifier" | "field_identifier" | "type_identifier"
            | "package_identifier" => Some(self.text(node).to_string()),
            "attribute" => {
                let obj = self.dotted(node.child_by_field_name("object")?)?;
                let attr = self.text(node.child_by_field_name("attribute")?);
                Some(format!("{obj}.{attr}"))
            }
            "member_expression" => {
                let obj = self.dotted(node.child_by_field_name("object")?)?;
                let prop = self.text(node.child_by_field_name("property")?);
                Some(format!("{obj}.{prop}"))
            }
            "selector_expression" => {
                let obj = self.dotted(node.child_by_field_name("operand")?)?;
                let field = self.text(node.child_by_field_name("field")?);
                Some(format!("{obj}.{field}"))
            }
            _ => None,
        }
    }

    // ---------- Python ----------
    fn python_call(&mut self, node: Node) {
        let Some(func) = node.child_by_field_name("function") else { return };
        let Some(name) = self.dotted(func) else { return };
        let args = self.call_args(node);
        let algo: Option<&str> = match name.as_str() {
            "hashlib.md5" => Some("MD5"),
            "hashlib.sha1" => Some("SHA-1"),
            "hashlib.sha256" => Some("SHA-256"),
            "DES.new" | "DES3.new" => Some("DES"),
            "ARC4.new" => Some("RC4"),
            "AES.new" => Some("AES"),
            "RSA.generate" => Some("RSA"),
            "ECC.generate" => Some("ECC"),
            "hashlib.new" => args
                .first()
                .and_then(|a| self.string_value(*a))
                .and_then(|s| algo_from_name(&s)),
            _ => None,
        };
        let Some(algo) = algo else { return };
        let key_size = if algo == "RSA" {
            args.first().and_then(|a| self.int_value(*a))
        } else {
            None
        };
        self.add(node, algo, key_size);
    }

    // ---------- Java ----------
    fn java_call(&mut self, node: Node) {
        let Some(name_node) = node.child_by_field_name("name") else { return };
        if self.text(name_node) != "getInstance" {
            return;
        }
        let args = self.call_args(node);
        let Some(first) = args.first() else { return };
        let Some(alg) = self.string_value(*first) else { return };
        let Some(algo) = algo_from_name(&alg) else { return };
        let key_size = if algo == "RSA" { self.java_key_size(node) } else { None };
        self.add(node, algo, key_size);
    }

    /// The key size is set by a later `initialize(1024)` call in the same method.
    fn java_key_size(&self, call: Node) -> Option<u32> {
        let mut scope = call;
        while let Some(parent) = scope.parent() {
            scope = parent;
            if matches!(scope.kind(), "method_declaration" | "constructor_declaration") {
                break;
            }
        }
        self.find_initialize(scope)
    }

    fn find_initialize(&self, node: Node) -> Option<u32> {
        if node.kind() == "method_invocation" {
            if let Some(n) = node.child_by_field_name("name") {
                if self.text(n) == "initialize" {
                    if let Some(v) = self.call_args(node).first().and_then(|a| self.int_value(*a)) {
                        return Some(v);
                    }
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if let Some(v) = self.find_initialize(child) {
                return Some(v);
            }
        }
        None
    }

    // ---------- Go ----------
    fn go_import(&mut self, node: Node) {
        let Some(path_node) = node.child_by_field_name("path") else { return };
        let path = self.string_value(path_node).unwrap_or_default();
        let algo = match path.as_str() {
            "crypto/md5" => "MD5",
            "crypto/sha1" => "SHA-1",
            "crypto/sha256" => "SHA-256",
            "crypto/des" => "DES",
            "crypto/rc4" => "RC4",
            "crypto/aes" => "AES",
            "crypto/rsa" => "RSA",
            "crypto/ecdsa" | "crypto/elliptic" => "ECC",
            _ => return,
        };
        self.add(node, algo, None);
    }

    fn go_call(&mut self, node: Node) {
        let Some(func) = node.child_by_field_name("function") else { return };
        let Some(name) = self.dotted(func) else { return };
        if name == "rsa.GenerateKey" {
            let args = self.call_args(node);
            if let Some(bits) = args.get(1).and_then(|a| self.int_value(*a)) {
                self.add(node, "RSA", Some(bits));
            }
            return;
        }
        // calls such as md5.Sum(...) or aes.NewCipher(...), also in files without imports
        if !name.contains('.') {
            return;
        }
        let algo = match name.split('.').next().unwrap_or("") {
            "md5" => "MD5",
            "sha1" => "SHA-1",
            "sha256" => "SHA-256",
            "des" => "DES",
            "rc4" => "RC4",
            "aes" => "AES",
            "ecdsa" => "ECC",
            _ => return,
        };
        self.add(node, algo, None);
    }

    // ---------- C / C++ (OpenSSL) ----------
    fn cpp_call(&mut self, node: Node) {
        let Some(func) = node.child_by_field_name("function") else { return };
        let name = self.text(func);
        let args = self.call_args(node);
        let (algo, key_size): (&str, Option<u32>) = match name {
            "MD5" | "MD5_Init" | "EVP_md5" => ("MD5", None),
            "SHA1" | "SHA1_Init" | "EVP_sha1" => ("SHA-1", None),
            "SHA256" | "SHA256_Init" | "EVP_sha256" => ("SHA-256", None),
            "RSA_generate_key" => ("RSA", args.first().and_then(|a| self.int_value(*a))),
            "RSA_generate_key_ex" => ("RSA", args.get(1).and_then(|a| self.int_value(*a))),
            n if n.starts_with("EVP_rc4") || n.starts_with("RC4") => ("RC4", None),
            n if n.starts_with("EVP_des") || n.starts_with("DES_") => ("DES", None),
            n if n.starts_with("EVP_aes") || n.starts_with("AES_") => ("AES", None),
            _ => return,
        };
        self.add(node, algo, key_size);
    }

    // ---------- JavaScript (Node.js crypto) ----------
    fn js_call(&mut self, node: Node) {
        let Some(func) = node.child_by_field_name("function") else { return };
        if func.kind() != "member_expression" {
            return;
        }
        let Some(prop) = func.child_by_field_name("property") else { return };
        let method = self.text(prop);
        if !matches!(
            method,
            "createHash" | "createHmac" | "createCipheriv" | "createDecipheriv" | "createCipher"
                | "createDecipher" | "generateKeyPairSync" | "generateKeyPair"
        ) {
            return;
        }
        let args = self.call_args(node);
        let Some(first) = args.first() else { return };
        let Some(alg) = self.string_value(*first) else { return };
        let Some(algo) = algo_from_name(&alg) else { return };
        let key_size = if method.starts_with("generateKeyPair") {
            args.iter().find_map(|a| self.find_modulus_length(*a))
        } else {
            None
        };
        self.add(node, algo, key_size);
    }

    fn find_modulus_length(&self, node: Node) -> Option<u32> {
        if node.kind() == "pair" {
            if let (Some(k), Some(v)) =
                (node.child_by_field_name("key"), node.child_by_field_name("value"))
            {
                if self.text(k) == "modulusLength" {
                    return self.int_value(v);
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if let Some(v) = self.find_modulus_length(child) {
                return Some(v);
            }
        }
        None
    }

    // ---------- walk the whole syntax tree ----------
    fn visit(&mut self, node: Node) {
        match (self.lang, node.kind()) {
            (Lang::Python, "call") => self.python_call(node),
            (Lang::Java, "method_invocation") => self.java_call(node),
            (Lang::Go, "import_spec") => self.go_import(node),
            (Lang::Go, "call_expression") => self.go_call(node),
            (Lang::Cpp, "call_expression") => self.cpp_call(node),
            (Lang::Js, "call_expression") => self.js_call(node),
            _ => {}
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.visit(child);
        }
    }
}

fn language_for(ext: &str) -> Option<(Lang, Language)> {
    match ext {
        "py" => Some((Lang::Python, tree_sitter_python::LANGUAGE.into())),
        "java" => Some((Lang::Java, tree_sitter_java::LANGUAGE.into())),
        "go" => Some((Lang::Go, tree_sitter_go::LANGUAGE.into())),
        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => Some((Lang::Cpp, tree_sitter_cpp::LANGUAGE.into())),
        "js" => Some((Lang::Js, tree_sitter_javascript::LANGUAGE.into())),
        _ => None,
    }
}

fn scan_file(path: &Path) -> Vec<Value> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    let Some((lang, language)) = language_for(&ext) else { return Vec::new() };
    let Ok(bytes) = fs::read(path) else { return Vec::new() };
    let src = String::from_utf8_lossy(&bytes).to_string();

    let mut parser = Parser::new();
    if parser.set_language(&language).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(&src, None) else { return Vec::new() };

    let mut scan = Scan {
        src: &src,
        path: path.to_string_lossy().to_string(),
        lang,
        findings: Vec::new(),
    };
    scan.visit(tree.root_node());
    scan.findings
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let target = args.get(1).map(String::as_str).unwrap_or(".");

    let walker = WalkDir::new(target)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.file_type().is_dir()
                && matches!(name.as_ref(), "target" | ".git" | "node_modules" | "__pycache__"))
        });

    let mut findings: Vec<Value> = Vec::new();
    for entry in walker.filter_map(Result::ok) {
        if entry.file_type().is_file() {
            findings.extend(scan_file(entry.path()));
        }
    }

    let json_text = serde_json::to_string_pretty(&findings).expect("findings are valid JSON");
    fs::write("findings_rust.json", json_text).expect("could not write findings_rust.json");

    for f in &findings {
        println!(
            "[{}] {}:{}  {}  {}",
            f["risk"].as_str().unwrap_or(""),
            f["file"].as_str().unwrap_or(""),
            f["line"],
            f["algorithm"].as_str().unwrap_or(""),
            f["reason"].as_str().unwrap_or("")
        );
    }
    println!("\nTotal findings: {} (saved to findings_rust.json)", findings.len());
}