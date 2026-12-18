use crate::*;
use archive::Local;
use sha2::{Digest, Sha256};
use std::process::Command;
pub fn stamp(p: &Path) -> String {
    fs::metadata(p)
        .map(|m| format!("{}-{:?}", m.len(), m.modified().ok()))
        .unwrap_or_default()
}
pub fn write(path: &Path, bytes: impl AsRef<[u8]>) -> Result<()> {
    use std::io::Write;
    let parent = path.parent().context("missing parent")?;
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes.as_ref())?;
    tmp.persist(path)?;
    Ok(())
}
pub fn read(p: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(p).ok()?).ok()
}
pub fn digest(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}
pub fn jadx(root: &Path) -> Result<Command> {
    let mut paths = Vec::new();
    if let Some(p) = std::env::var_os("JADX_PATH") {
        paths.push(PathBuf::from(p))
    }
    if let Some(env) = std::env::var_os("PATH") {
        for d in std::env::split_paths(&env) {
            for name in ["jadx", "jadx.bat", "jadx.exe"] {
                paths.push(d.join(name))
            }
        }
    }
    let mut roots = vec![root.join("tools")];
    if let Some(app) = std::env::var_os("LOCALAPPDATA") {
        let p = PathBuf::from(app).join("Microsoft/WinGet/Packages");
        roots.extend(
            fs::read_dir(p)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .to_lowercase()
                        .contains("jadx")
                })
                .map(|e| e.path()),
        );
    }
    for dir in roots {
        paths.extend(
            walkdir::WalkDir::new(dir)
                .max_depth(5)
                .into_iter()
                .flatten()
                .filter(|e| {
                    let s = e.file_name().to_string_lossy();
                    matches!(s.as_ref(), "jadx" | "jadx.bat" | "jadx.exe")
                        || s.starts_with("jadx") && s.ends_with("-all.jar")
                })
                .map(|e| e.into_path()),
        )
    }
    let p = paths
        .into_iter()
        .find(|p| p.is_file())
        .context("Установите JADX или задайте JADX_PATH")?;
    if p.extension().is_some_and(|s| s == "jar") {
        let mut c = Command::new("java");
        c.args(["-Xmx4g", "-cp"]).arg(p).arg("jadx.cli.JadxCLI");
        Ok(c)
    } else {
        Ok(Command::new(p))
    }
}
fn jadx_version(root: &Path) -> Result<String> {
    static CACHE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(v) = CACHE.get() {
        return Ok(v.clone());
    }
    let v = tool_version(jadx(root)?)?;
    let _ = CACHE.set(v.clone());
    Ok(v)
}
pub fn tool_version(mut cmd: Command) -> Result<String> {
    let o = cmd.arg("--version").output()?;
    ensure!(
        o.status.success(),
        "Не удалось запустить {:?}",
        cmd.get_program()
    );
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_owned())
}
fn ready(dir: &Path, f: &Local) -> bool {
    if !dir.join("sources").is_dir()
        || fs::read_dir(dir.join("sources"))
            .ok()
            .and_then(|mut d| d.next())
            .is_none()
    {
        return false;
    }
    let Ok(xml) = fs::read_to_string(dir.join("resources/AndroidManifest.xml")) else {
        return false;
    };
    xml.contains(&format!("versionCode=\"{}\"", f.version.code))
        && xml.contains(&format!("versionName=\"{}\"", f.version.name))
        && xml.contains("package=\"ru.oneme.app\"")
}
pub fn select<'a>(files: &'a [Local], id: Option<&str>, index: usize) -> Result<&'a Local> {
    let Some(id) = id else {
        return files.get(index).context("Недостаточно сборок");
    };
    let found = files
        .iter()
        .filter(|f| {
            f.version.name == id
                || f.version.code.to_string() == id
                || f.path.file_name().is_some_and(|s| s == id)
                || f.path == Path::new(id)
                || f.path
                    .canonicalize()
                    .ok()
                    .is_some_and(|p| Some(p) == Path::new(id).canonicalize().ok())
        })
        .collect::<Vec<_>>();
    ensure!(
        found.len() == 1,
        "Сборка {id} отсутствует или неоднозначна. Укажите точный путь к APK"
    );
    Ok(found[0])
}
impl App {
    pub fn meta(&self, f: &Local, verify: bool) -> Result<Value> {
        let p = self
            .data
            .join("cache")
            .join(format!("{}.json", digest(&f.path.to_string_lossy())));
        let st = format!("v2-{}", stamp(&f.path));
        if !self.cli.force {
            if let Some(v) = read(&p) {
                if v["stamp"] == st
                    && v["sha256"]
                        .as_str()
                        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    && v["version_code"] == f.version.code
                    && v["version_name"] == f.version.name
                    && (!verify || v["verified"] == true)
                {
                    return Ok(v);
                }
            }
        }
        let text = apk::badging(&f.path)?;
        let field = |k: &str| {
            text.lines()
                .find(|s| s.starts_with(k))
                .and_then(|s| s.split_once(':'))
                .map(|(_, v)| v.trim().trim_matches('\''))
        };
        let sha = archive::hash(&f.path)?;
        let accepted = if verify {
            apk::verify(&f.path)?;
            true
        } else {
            apk::verify(&f.path).is_ok()
        };
        let v = json!({"path":f.path,"filename":f.path.file_name().unwrap().to_string_lossy(),"version_name":f.version.name,"version_code":f.version.code,"package":"ru.oneme.app","min_sdk":field("minSdkVersion:").or_else(||field("sdkVersion:")),"target_sdk":field("targetSdkVersion:"),"abis":field("native-code:").unwrap_or("").split("' '").collect::<Vec<_>>(),"size_bytes":fs::metadata(&f.path)?.len(),"sha256":sha,"stamp":st,"verified":accepted,"certificate":accepted.then_some(apk::CERT)});
        write(&p, v.to_string())?;
        Ok(v)
    }
    pub fn dir(&self, f: &Local, meta: &Value, files: &[Local]) -> PathBuf {
        let base = self.root.join("decompiled");
        let standard = base.join(&f.version.name);
        let count = files
            .iter()
            .filter(|x| x.version.name == f.version.name)
            .count();
        let marker = read(&standard.join(".max-watch.json"));
        if marker
            .as_ref()
            .is_some_and(|m| m["sha256"] == meta["sha256"])
            || count == 1 && marker.is_none() && (!standard.exists() || ready(&standard, f))
        {
            standard
        } else {
            base.join(format!(
                "{}-{}-{}",
                f.version.name,
                f.version.code,
                &meta["sha256"].as_str().unwrap()[..12]
            ))
        }
    }
    pub fn prepare(
        &self,
        f: &Local,
        meta: &Value,
        dir: &Path,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        let ready_now = ready(dir, f);
        let marker = read(&dir.join(".max-watch.json"));
        let executable = jadx(&self.root).ok().map(|cmd| {
            let path = cmd
                .get_args()
                .find(|arg| Path::new(arg).extension().is_some_and(|x| x == "jar"))
                .unwrap_or(cmd.get_program());
            format!("{}:{}", path.to_string_lossy(), stamp(Path::new(path)))
        });
        let ver = match &marker {
            Some(m)
                if !self.cli.force
                    && executable.is_some()
                    && m["executable"] == json!(executable)
                    && m["jadx"].is_string() =>
            {
                Ok(m["jadx"].as_str().unwrap().to_string())
            }
            _ => jadx_version(&self.root),
        };
        let threads = self.cfg.decompiler.threads.clamp(
            1,
            std::thread::available_parallelism().map_or(8, usize::from),
        );
        let deobf = self.cfg.decompiler.deobfuscate;
        let key = json!({"executable":executable,"sha256":meta["sha256"],"jadx":ver.as_ref().ok(),"threads":threads,"deobfuscate":deobf});
        if ready_now && !self.cli.force {
            if let Some(m) = &marker {
                let mut cached = m.clone();
                let issue = cached.as_object_mut().and_then(|o| o.remove("warning"));
                if !self.cli.force
                    && cached.get("executable").is_none()
                    && cached["jadx"] == key["jadx"]
                    && cached["sha256"] == key["sha256"]
                    && cached["threads"] == key["threads"]
                    && cached["deobfuscate"] == key["deobfuscate"]
                {
                    cached["executable"] = json!(executable);
                    let mut update = m.clone();
                    update["executable"] = json!(executable);
                    write(&dir.join(".max-watch.json"), update.to_string())?;
                }
                if cached == key || ver.is_err() && m["sha256"] == meta["sha256"] {
                    if let Some(Value::String(w)) = issue {
                        warnings.push(w)
                    }
                    return Ok(());
                }
            } else if !deobf {
                write(&dir.join(".max-watch.json"), key.to_string())?;
                return Ok(());
            }
        }
        ver?;
        let parent = dir.parent().unwrap();
        fs::create_dir_all(parent)?;
        let tmp = tempfile::tempdir_in(parent)?;
        let mut cmd = jadx(&self.root)?;
        cmd.arg("-d")
            .arg(tmp.path())
            .arg("-j")
            .arg(threads.to_string());
        if deobf {
            cmd.arg("--deobf");
        }
        let out = cmd.arg(&f.path).output()?;
        let log = self.data.join("logs").join(format!(
            "{}.log",
            dir.file_name().unwrap().to_string_lossy()
        ));
        write(&log, [out.stdout, out.stderr].concat())?;
        ensure!(
            ready(tmp.path(), f),
            "JADX не подготовил исходники, см. {}",
            log.display()
        );
        let mut info = key;
        if !out.status.success() {
            let msg = format!(
                "JADX {}: {}, см. {}",
                f.version.name,
                out.status,
                log.display()
            );
            warnings.push(msg.clone());
            info["warning"] = json!(msg)
        }
        write(&tmp.path().join(".max-watch.json"), info.to_string())?;
        let backup = parent.join(format!(
            "{}.previous",
            tmp.path().file_name().unwrap().to_string_lossy()
        ));
        if dir.exists() {
            ensure!(!backup.exists(), "Backup exists");
            fs::rename(dir, &backup)?;
        }
        if let Err(e) = fs::rename(tmp.path(), dir) {
            if backup.exists() {
                fs::rename(&backup, dir)?
            }
            return Err(e.into());
        }
        if backup.exists() {
            warnings.push(format!(
                "Старая декомпиляция сохранена в {}",
                backup.display()
            ))
        }
        Ok(())
    }
    pub fn inventory(&self, files: &[Local], import: bool) -> Result<Value> {
        let mut rows = vec![];
        let mut warnings = vec![];
        for f in files {
            let mut v = self.meta(f, false)?;
            let dir = self.dir(f, &v, files);
            v["decompiled_dir"] = json!(ready(&dir, f).then_some(&dir));
            v["report_count"] = json!(fs::read_dir(self.root.join("diffs"))
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "md")
                    && e.file_name().to_string_lossy().contains(&f.version.name))
                .count());
            if v["verified"] == false {
                warnings.push(format!("Подпись не подтверждена: {}", f.path.display()))
            } else if import {
                archive::record(
                    &archive::db(&self.data)?,
                    &f.version,
                    &f.path,
                    v["sha256"].as_str().unwrap(),
                )?;
            }
            if !rows.iter().any(|r: &Value| r["sha256"] == v["sha256"]) {
                rows.push(v)
            }
        }
        let dirs = fs::read_dir(self.root.join("decompiled"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.join("resources").exists() && p.join("sources").exists())
            .collect::<Vec<_>>();
        Ok(
            json!({"root":self.root,"apks":rows,"latest":rows.first(),"previous":rows.get(1),"decompiled":dirs,"warnings":warnings}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn local(path: &str, code: u64) -> Local {
        Local {
            version: Version {
                name: "26.45.0".into(),
                code,
            },
            path: path.into(),
        }
    }
    #[test]
    fn ambiguous_name() {
        let files = [local("one.apk", 1), local("two.apk", 2)];
        assert!(select(&files, Some("26.45.0"), 0).is_err());
        assert_eq!(
            select(&files, Some("2"), 0).unwrap().path,
            Path::new("two.apk")
        );
    }
    #[test]
    fn bind_sources_by_manifest() -> Result<()> {
        let t = tempfile::tempdir()?;
        let d = t.path().join("Каталог с пробелами");
        fs::create_dir_all(d.join("sources/one"))?;
        let p = d.join("resources/AndroidManifest.xml");
        write(
            &p,
            r#"<manifest package="ru.oneme.app" android:versionCode="6960" android:versionName="26.45.0"/>"#,
        )?;
        assert!(ready(&d, &local("MAX.apk", 6960)));
        assert!(!ready(&d, &local("MAX.apk", 6961)));
        Ok(())
    }
}
