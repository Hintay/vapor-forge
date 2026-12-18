//! Release signing for the in-client updater.
//!
//! The private key is an ML-DSA-87 PKCS#8 document in PEM form. The public key
//! is printed as the hex line kept in `res/release-signing.pub`.

use std::fs;
use std::io::Write;
use std::path::Path;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_87_SIGNING};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use vapor_forge_tool_support::hex_compact;

const PEM_LABEL: &str = "PRIVATE KEY";

fn main() {
    if let Err(error) = run() {
        eprintln!("vapor-forge-release-sign: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["keygen", private] => keygen(Path::new(private)),
        ["public", private] => {
            let pair = load(Path::new(private))?;
            println!("{}", hex_compact(pair.public_key().as_ref()));
            Ok(())
        }
        ["sign", private, message, signature] => {
            sign(Path::new(private), Path::new(message), Path::new(signature))
        }
        ["-h" | "--help" | "help"] => {
            println!("{}", usage());
            Ok(())
        }
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage:\n  \
     vapor-forge-release-sign keygen <private-key-out>\n  \
     vapor-forge-release-sign public <private-key>\n  \
     vapor-forge-release-sign sign <private-key> <file> <signature-out>"
        .to_owned()
}

fn keygen(private: &Path) -> Result<(), String> {
    let pair = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING)
        .map_err(|_| "key generation failed".to_owned())?;
    let der = pair
        .private_key()
        .as_der()
        .map_err(|_| "the private key cannot be encoded".to_owned())?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(private)
        .map_err(|error| format!("{}: {error}", private.display()))?;
    file.write_all(pem(der.as_ref()).as_bytes())
        .map_err(|error| format!("{}: {error}", private.display()))?;
    println!("{}", hex_compact(pair.public_key().as_ref()));
    Ok(())
}

fn sign(private: &Path, message: &Path, signature: &Path) -> Result<(), String> {
    let pair = load(private)?;
    let message = fs::read(message).map_err(|error| format!("{}: {error}", message.display()))?;
    let mut buffer = vec![0; ML_DSA_87_SIGNING.signature_len()];
    let length = pair
        .sign(&message, &mut buffer)
        .map_err(|_| "signing failed".to_owned())?;
    fs::write(signature, &buffer[..length])
        .map_err(|error| format!("{}: {error}", signature.display()))
}

fn load(private: &Path) -> Result<PqdsaKeyPair, String> {
    let text =
        fs::read_to_string(private).map_err(|error| format!("{}: {error}", private.display()))?;
    let der =
        unpem(&text).ok_or_else(|| format!("{}: not a PEM private key", private.display()))?;
    PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &der)
        .map_err(|error| format!("{}: not an ML-DSA-87 key ({error})", private.display()))
}

fn pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut text = format!("-----BEGIN {PEM_LABEL}-----\n");
    for line in body.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).unwrap_or_default());
        text.push('\n');
    }
    text.push_str(&format!("-----END {PEM_LABEL}-----\n"));
    text
}

fn unpem(text: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {PEM_LABEL}-----");
    let end = format!("-----END {PEM_LABEL}-----");
    let body = text.trim().strip_prefix(&begin)?.strip_suffix(&end)?;
    let body: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(body).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_round_trips() {
        let der: Vec<u8> = (0..=255).collect();
        assert_eq!(unpem(&pem(&der)).unwrap(), der);
        assert!(unpem("not a key").is_none());
    }
}
