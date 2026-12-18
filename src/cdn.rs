use crate::apk::{self, Version};
use anyhow::{ensure, Context, Result};
use reqwest::{blocking::Client, header::CONTENT_RANGE, StatusCode};
use std::{
    io::{self, Read},
    path::Path,
    time::Duration,
};
use tempfile::NamedTempFile;

const URL: &str = "https://download.cdn.oneme.ru/android/release/google/MAX.apk";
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

pub fn check() -> Result<(Version, u64)> {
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
    let mut buf = Vec::new();
    r.take(CHUNK).read_to_end(&mut buf)?;
    match apk::probe(&buf) {
        Ok(v) => Ok((v, buf.len() as u64)),
        Err(e) => {
            eprintln!("Partial manifest unavailable ({e}), checking full APK");
            let tmp = download(&std::env::temp_dir())?;
            Ok((
                apk::inspect(tmp.path())?,
                tmp.as_file().metadata()?.len() + buf.len() as u64,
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
