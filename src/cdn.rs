use crate::apk::{self, Version};
use anyhow::{ensure, Context, Result};
use reqwest::{blocking::Client, header::CONTENT_RANGE, StatusCode};
use std::{
    io::{self, Read},
    path::Path,
    time::Duration,
};
use tempfile::NamedTempFile;

pub const URL: &str = "https://download.cdn.oneme.ru/android/release/google/MAX.apk";
const LIMIT: u64 = 512 * 1024 * 1024;
const CHUNK: u64 = 65536;

fn client() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(240))
        .build()?)
}

fn request(partial: bool) -> Result<reqwest::blocking::Response> {
    let client = client()?;
    for attempt in 0..=2 {
        let mut req = client.get(URL);
        if partial {
            req = req
                .timeout(Duration::from_secs(40))
                .header("Range", "bytes=0-65535");
        }
        match req.send().and_then(|r| r.error_for_status()) {
            Ok(r) => return Ok(r),
            Err(e)
                if attempt < 2
                    && (e.is_timeout()
                        || e.is_connect()
                        || e.status().is_some_and(|s| s.is_server_error())) =>
            {
                eprintln!("CDN unavailable, retrying...");
                std::thread::sleep(Duration::from_secs(1 << attempt));
            }
            Err(e) => return Err(e.into()),
        }
    }
    unreachable!()
}

pub fn check() -> Result<(Version, u64, serde_json::Value)> {
    crate::apk::sdk()?;
    let r = request(true)?;
    if r.status() == StatusCode::PARTIAL_CONTENT {
        let range = r
            .headers()
            .get(CONTENT_RANGE)
            .context("Missing Content-Range")?
            .to_str()?;
        ensure!(range.starts_with("bytes 0-"), "Wrong range");
    } else {
        ensure!(r.status() == StatusCode::OK, "Unexpected response")
    }
    let header = |k: &str| r.headers().get(k).and_then(|v| v.to_str().ok());
    let size = header("content-range")
        .and_then(|h| h.split_once('/'))
        .and_then(|(_, n)| n.parse::<u64>().ok())
        .or_else(|| r.content_length());
    let meta = serde_json::json!({"size_bytes":size,"last_modified":header("last-modified"),"etag":header("etag"),"url":URL});
    let mut buf = Vec::new();
    r.take(CHUNK).read_to_end(&mut buf)?;
    match apk::probe(&buf) {
        Ok(v) => Ok((v, buf.len() as u64, meta)),
        Err(e) => {
            if let Some(n) = size {
                if let Ok((version, transferred)) = central_directory(n) {
                    return Ok((version, buf.len() as u64 + transferred, meta));
                }
            }
            eprintln!("Манифест не найден в диапазоне ({e}), проверяю полный APK");
            let tmp = download(&std::env::temp_dir())?;
            Ok((
                apk::inspect(tmp.path())?,
                tmp.as_file().metadata()?.len() + buf.len() as u64,
                meta,
            ))
        }
    }
}

pub fn download(dir: &Path) -> Result<NamedTempFile> {
    let r = request(false)?;
    let size = r.content_length();
    ensure!(
        r.status() == StatusCode::OK && size.unwrap_or(0) <= LIMIT,
        "Unexpected APK response"
    );
    let mut file = tempfile::Builder::new().suffix(".part").tempfile_in(dir)?;
    let n = io::copy(&mut r.take(LIMIT + 1), &mut file)?;
    ensure!(
        n <= LIMIT && size.is_none_or(|s| s == n),
        "Invalid APK size"
    );
    file.as_file().sync_all()?;
    Ok(file)
}

fn range(client: &Client, offset: u64, len: u64) -> Result<Vec<u8>> {
    ensure!(
        (1..=16 * 1024 * 1024).contains(&len),
        "ZIP range out of bounds"
    );
    let r = client
        .get(URL)
        .header("Range", format!("bytes={offset}-{}", offset + len - 1))
        .send()?;
    ensure!(
        r.status() == StatusCode::PARTIAL_CONTENT
            && r.headers()
                .get(CONTENT_RANGE)
                .and_then(|h| h.to_str().ok())
                .is_some_and(|s| s.starts_with(&format!("bytes {offset}-"))),
        "Unexpected range"
    );
    let mut bytes = Vec::new();
    r.take(len).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == len, "Short response");
    Ok(bytes)
}
fn u32_at(s: &[u8], i: usize) -> Result<u64> {
    Ok(u32::from_le_bytes(s.get(i..i + 4).context("ZIP truncated")?.try_into()?) as u64)
}
fn u16_at(s: &[u8], i: usize) -> Result<usize> {
    Ok(u16::from_le_bytes(s.get(i..i + 2).context("ZIP truncated")?.try_into()?) as usize)
}
fn manifest_offset(cd: &[u8]) -> Result<(u64, u64)> {
    let mut pos = 0;
    while cd.get(pos..pos + 4) == Some(b"PK\x01\x02") {
        let n = u16_at(cd, pos + 28)?;
        if cd.get(pos + 46..pos + 46 + n) == Some(b"AndroidManifest.xml") {
            return Ok((u32_at(cd, pos + 42)?, u32_at(cd, pos + 20)?));
        }
        pos += 46 + n + u16_at(cd, pos + 30)? + u16_at(cd, pos + 32)?;
    }
    anyhow::bail!("manifest missing")
}
fn central_directory(size: u64) -> Result<(Version, u64)> {
    ensure!((22..=LIMIT).contains(&size), "Unexpected APK size");
    let c = client()?;
    let n = size.min(65557);
    let tail = range(&c, size - n, n)?;
    let end = tail
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .context("Missing EOCD")?;
    let len = u32_at(&tail, end + 12)?;
    let pos = u32_at(&tail, end + 16)?;
    let cd = range(&c, pos, len)?;
    let (offset, z) = manifest_offset(&cd)?;
    let part = range(
        &c,
        offset,
        (z + 65536).min(size.checked_sub(offset).context("Invalid offset")?),
    )?;
    Ok((apk::probe(&part)?, n + len + part.len() as u64))
}
#[test]
fn locate_manifest() {
    let mut cd = vec![0; 46];
    cd[..4].copy_from_slice(b"PK\x01\x02");
    cd[28] = 19;
    cd[42] = 99;
    cd[20] = 37;
    cd.extend(b"AndroidManifest.xml");
    assert_eq!(manifest_offset(&cd).unwrap(), (99, 37));
    assert!(manifest_offset(&cd[..30]).is_err());
}
