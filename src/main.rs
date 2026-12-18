mod apk;
mod archive;
mod cdn;
use anyhow::{ensure, Result};
use apk::Version;
use clap::{Parser, Subcommand};
use std::{path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(long, global = true)]
    archive: Option<PathBuf>,
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Compare CDN metadata with the local archive
    Check {
        #[arg(long)]
        json: bool,
    },
    /// Download and verify a new release
    Sync {
        /// Download even if the build number is known
        #[arg(long)]
        force: bool,
    },
    /// Verify local APKs and index them in SQLite
    Import,
    /// List indexed releases
    History,
    /// Periodically check and sync until Ctrl+C
    Watch {
        #[arg(long,default_value_t=15,value_parser=clap::value_parser!(u64).range(1..=1440))]
        minutes: u64,
    },
}

fn status(remote: &Version, local: Option<&Version>) -> &'static str {
    match local {
        None => "empty",
        Some(v) if remote.code > v.code => "update",
        Some(v) if remote.code < v.code => "rollback",
        Some(v) if remote != v => "changed",
        _ => "current",
    }
}

struct Paths {
    archive: PathBuf,
    data: PathBuf,
}
impl Paths {
    fn run(&self, sync: bool, force: bool, json: bool) -> Result<()> {
        let (remote, bytes) = cdn::check()?;
        let files = archive::list(&self.archive)?;
        let local = files.first().map(|f| &f.version);
        let state = status(&remote, local);
        if json {
            println!(
                "{}",
                serde_json::json!({"remote":remote,"local":local,"status":state,"probe_bytes":bytes})
            );
        } else {
            println!(
                "MAX CDN  {} ({})  [{state}]  {bytes} bytes",
                remote.name, remote.code
            );
            if let Some(v) = local {
                println!("Local    {} ({})", v.name, v.code)
            }
        }
        if !sync {
            return Ok(());
        }
        let db = archive::db(&self.data)?;
        if !force {
            if state == "rollback" {
                eprintln!("CDN build is older. Use sync --force to archive it.");
                return Ok(());
            }
            if let Some(file) = files.iter().find(|f| f.version == remote) {
                apk::verify(&file.path)?;
                return archive::record(&db, &remote, &file.path, &archive::hash(&file.path)?);
            }
        }
        std::fs::create_dir_all(&self.archive)?;
        eprintln!("Downloading MAX {}...", remote.name);
        let tmp = cdn::download(&self.archive)?;
        apk::verify(tmp.path())?;
        ensure!(
            apk::inspect(tmp.path())? == remote,
            "Version changed during download. Retry sync."
        );
        let sha = archive::hash(tmp.path())?;
        for file in files.iter().filter(|f| f.version == remote) {
            if archive::hash(&file.path)? == sha {
                println!("Already archived");
                return archive::record(&db, &remote, &file.path, &sha);
            }
        }
        let mut dest = self.archive.join(format!("MAX {}.apk", remote.name));
        if dest.try_exists()? {
            dest = self.archive.join(format!(
                "MAX {} ({}-{}).apk",
                remote.name,
                remote.code,
                &sha[..12]
            ))
        }
        tmp.persist_noclobber(&dest)?;
        archive::record(&db, &remote, &dest, &sha)?;
        println!("Saved {}  SHA-256 {sha}", dest.display());
        Ok(())
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let paths = Paths {
        archive: cli
            .archive
            .unwrap_or_else(|| root.ancestors().nth(2).unwrap_or(&root).join("apks")),
        data: cli.data.unwrap_or_else(|| root.join("data")),
    };
    match cli.command {
        Action::Check { json } => paths.run(false, false, json),
        Action::Sync { force } => paths.run(true, force, false),
        Action::History => archive::history(&archive::db(&paths.data)?),
        Action::Import => {
            let db = archive::db(&paths.data)?;
            for f in archive::list(&paths.archive)? {
                apk::verify(&f.path)?;
                archive::record(&db, &f.version, &f.path, &archive::hash(&f.path)?)?;
                println!(
                    "Verified {} ({})  {}",
                    f.version.name,
                    f.version.code,
                    f.path.display()
                )
            }
            Ok(())
        }
        Action::Watch { minutes } => loop {
            if let Err(e) = paths.run(true, false, false) {
                eprintln!("Sync failed: {e:#}")
            }
            std::thread::sleep(Duration::from_secs(minutes * 60))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare() {
        let v = |name: &str, code| Version {
            name: name.to_string(),
            code,
        };
        let r = v("26.45.0", 6960);
        assert_eq!(status(&r, None), "empty");
        assert_eq!(status(&r, Some(&r)), "current");
        assert_eq!(status(&r, Some(&v("26.45.0", 6959))), "update");
        assert_eq!(status(&r, Some(&v("26.46.0", 6961))), "rollback");
        assert_eq!(status(&r, Some(&v("26.44.1", 6960))), "changed");
    }
}

#[test]
#[ignore = "requires network, Android SDK and Java"]
fn live_sync() -> anyhow::Result<()> {
    let tmp = tempfile::tempdir()?;
    let paths = Paths {
        archive: tmp.path().join("apks"),
        data: tmp.path().join("db"),
    };
    paths.run(true, false, false)?;
    let files = archive::list(&paths.archive)?;
    assert_eq!(files.len(), 1);
    let db = archive::db(&paths.data)?;
    let digest: String = db.query_row("SELECT sha256 FROM releases", [], |row| row.get(0))?;
    assert_eq!(digest, archive::hash(&files[0].path)?);
    Ok(())
}
