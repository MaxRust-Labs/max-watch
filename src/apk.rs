use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
};
use zip::{write::SimpleFileOptions, ZipWriter};

pub const CERT: &str = "1684414033eb263e2c615f8b7df5ed8793850a07656304997fbf07e9e21e1e93";
const MANIFEST: &str = "AndroidManifest.xml";

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Version {
    pub name: String,
    pub code: u64,
}

pub fn sdk() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("MAX_WATCH_BUILD_TOOLS") {
        return Ok(dir.into());
    }
    let dir = std::env::var_os("ANDROID_HOME")
        .or_else(|| std::env::var_os("ANDROID_SDK_ROOT"))
        .context("Set ANDROID_HOME or MAX_WATCH_BUILD_TOOLS")?;
    std::fs::read_dir(PathBuf::from(dir).join("build-tools"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.join(format!("aapt2{}", std::env::consts::EXE_SUFFIX))
                .is_file()
        })
        .max_by_key(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .split('.')
                .flat_map(str::parse::<u32>)
                .collect::<Vec<_>>()
        })
        .context("Android SDK Build Tools missing")
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 80
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        && name != "."
        && name != ".."
}
fn parse(line: &str) -> Result<Version> {
    let field = |key: &str| {
        line.split_once(key)
            .and_then(|(_, v)| v.split_once('\''))
            .map(|(v, _)| v)
            .context("Invalid aapt2 output")
    };
    ensure!(field("name='")? == "ru.oneme.app", "Unexpected package");
    let name = field("versionName='")?;
    ensure!(valid_name(name), "Invalid version name");
    Ok(Version {
        name: name.to_string(),
        code: field("versionCode='")?.parse()?,
    })
}

pub fn badging(path: &Path) -> Result<String> {
    let out = Command::new(sdk()?.join("aapt2"))
        .args(["dump", "badging"])
        .arg(path)
        .output()?;
    ensure!(
        out.status.success(),
        "aapt2 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
pub fn inspect(path: &Path) -> Result<Version> {
    let text = badging(path)?;
    parse(
        text.lines()
            .find(|l| l.starts_with("package:"))
            .context("No package")?,
    )
}

pub fn probe(mut bytes: &[u8]) -> Result<Version> {
    let mut entry = zip::read::read_zipfile_from_stream(&mut bytes)?.context("Empty ZIP")?;
    ensure!(
        entry.name() == MANIFEST && entry.size() <= 1024 * 1024,
        "Manifest not in first entry"
    );
    let mut xml = Vec::new();
    (&mut entry).take(1024 * 1024 + 1).read_to_end(&mut xml)?;
    ensure!(xml.len() as u64 == entry.size(), "Incomplete manifest");
    let mut tmp = tempfile::Builder::new().suffix(".apk").tempfile()?;
    let mut writer = ZipWriter::new(tmp.as_file_mut());
    writer.start_file(MANIFEST, SimpleFileOptions::default())?;
    writer.write_all(&xml)?;
    writer.finish()?;
    inspect(tmp.path())
}

pub fn verify(path: &Path) -> Result<()> {
    let out = Command::new("java")
        .arg("-jar")
        .arg(sdk()?.join("lib/apksigner.jar"))
        .args(["verify", "--print-certs"])
        .arg(path)
        .output()?;
    if !out.status.success() {
        bail!(
            "Signature verification failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let digests: Vec<_> = s
        .lines()
        .filter(|l| l.starts_with("Signer #"))
        .filter_map(|l| {
            l.split_once(" certificate SHA-256 digest: ")
                .map(|(_, v)| v)
        })
        .collect();
    ensure!(digests == [CERT], "Unknown signing certificate");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bad_package() {
        assert!(parse("package: name='other' versionCode='1' versionName='1'").is_err())
    }
    #[test]
    fn unsafe_name() {
        assert!(parse("package: name='ru.oneme.app' versionCode='1' versionName='../1'").is_err())
    }
    #[test]
    fn metadata() {
        assert_eq!(
            parse("package: name='ru.oneme.app' versionCode='6960' versionName='26.45.0'")
                .unwrap()
                .code,
            6960
        )
    }
    #[test]
    fn truncated() {
        assert!(probe(b"PK").is_err())
    }
}
