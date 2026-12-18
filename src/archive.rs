use crate::apk::{self, Version};
use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Serialize, Debug)]
pub struct Local {
    pub version: Version,
    pub path: PathBuf,
}

pub fn list(dir: &Path) -> Result<Vec<Local>> {
    let mut files = Vec::new();
    if !dir.try_exists()? {
        return Ok(files);
    }
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("apk"))
        {
            match apk::inspect(&path) {
                Ok(version) => files.push(Local { version, path }),
                Err(e) => eprintln!("Skipping {}: {e}", path.display()),
            }
        }
    }
    files.sort_by_key(|l| std::cmp::Reverse(l.version.code));
    Ok(files)
}

pub fn db(dir: &Path) -> Result<Connection> {
    fs::create_dir_all(dir)?;
    let db = Connection::open(dir.join("releases.db"))?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS releases(
 sha256 TEXT PRIMARY KEY, name TEXT NOT NULL, code INTEGER NOT NULL,
 path TEXT NOT NULL, first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);",
    )?;
    Ok(db)
}

pub fn hash(path: &Path) -> Result<String> {
    let mut digest = Sha256::new();
    io::copy(&mut fs::File::open(path)?, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

pub fn record(db: &Connection, v: &Version, path: &Path, sha: &str) -> Result<()> {
    db.execute(
        "INSERT INTO releases(sha256,name,code,path) VALUES (?1,?2,?3,?4)
 ON CONFLICT(sha256) DO UPDATE SET path=excluded.path",
        params![
            sha,
            v.name,
            v.code,
            path.to_str().context("Unsupported path")?
        ],
    )?;
    Ok(())
}

pub fn history(db: &Connection) -> Result<()> {
    let mut stmt = db.prepare(
        "SELECT name,code,sha256,first_seen,path FROM releases ORDER BY code DESC,first_seen DESC",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        println!(
            "{} ({})  {}  {} UTC  {}",
            row.get::<_, String>(0)?,
            row.get::<_, u64>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?
        );
    }
    Ok(())
}

#[test]
fn same_version_different_content_is_preserved() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let conn = db(tmp.path())?;
    let v = Version {
        name: "26.45.0".into(),
        code: 6960,
    };
    for (path, digest) in [("a.apk", "one"), ("renamed.apk", "one"), ("b.apk", "two")] {
        record(&conn, &v, Path::new(path), digest)?;
    }
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM releases", [], |row| row
            .get::<_, u32>(0))?,
        2
    );
    assert_eq!(
        conn.query_row("SELECT path FROM releases WHERE sha256='one'", [], |row| {
            row.get::<_, String>(0)
        })?,
        "renamed.apk"
    );
    Ok(())
}
