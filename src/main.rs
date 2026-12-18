mod analysis;
mod apk;
mod archive;
mod cdn;
mod report;
mod service;
mod work;
use anyhow::{bail, ensure, Context, Result};
use apk::Version;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::IsTerminal,
    path::{Path, PathBuf},
    time::Duration,
};
use work::{read, select, write};
#[derive(Parser)]
#[command(version, about = "MAX Android · проверка, архив и анализ релизов")]
struct Cli {
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    #[arg(long, global = true)]
    archive: Option<PathBuf>,
    #[arg(long, global = true)]
    data: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true, requires = "json")]
    full: bool,
    #[arg(long, global = true)]
    quiet: bool,
    #[arg(long, global = true)]
    no_color: bool,
    #[arg(long, global = true)]
    force: bool,
    #[arg(long, global = true)]
    offline: bool,
    #[arg(long, global = true)]
    features: bool,
    #[arg(long, global = true)]
    old: Option<String>,
    #[arg(long, global = true)]
    new: Option<String>,
    #[command(subcommand)]
    command: Option<Action>,
}
#[derive(Subcommand, Default)]
enum Action {
    /// Версия на CDN и в архиве
    #[default]
    Check,
    /// Загрузить проверенный APK
    Sync,
    /// Сравнить сборки с автоматической подготовкой
    Analyze,
    /// Сравнить локальные сборки
    Diff,
    /// Запустить JADX
    Decompile {
        version: Option<String>,
    },
    Inventory,
    Import,
    History,
    Doctor,
    /// Следить за релизами и при желании анализировать их
    Watch {
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..=1440))]
        minutes: Option<u64>,
        #[arg(long)]
        analyze: bool,
        #[arg(long)]
        telegram: bool,
        #[arg(long)]
        once: bool,
    },
    /// Локальная панель и API
    Web {
        #[arg(long, default_value_t = 8787)]
        port: u16,
    },
    /// Уведомления и команды приватного бота
    Telegram {
        #[arg(long)]
        test: bool,
        #[arg(long)]
        dry_run: bool,
    },
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Config {
    root: Option<PathBuf>,
    monitor: Monitor,
    decompiler: Decompiler,
    analysis: AnalysisConfig,
    output: Output,
}
#[derive(Deserialize)]
#[serde(default)]
struct Monitor {
    interval_minutes: u64,
    auto_download: bool,
    auto_analyze: bool,
    features: bool,
}
impl Default for Monitor {
    fn default() -> Self {
        Self {
            interval_minutes: 15,
            auto_download: true,
            auto_analyze: false,
            features: false,
        }
    }
}
#[derive(Deserialize)]
#[serde(default)]
struct Decompiler {
    threads: usize,
    deobfuscate: bool,
}
impl Default for Decompiler {
    fn default() -> Self {
        Self {
            threads: 8,
            deobfuscate: false,
        }
    }
}
#[derive(Deserialize)]
#[serde(default)]
struct AnalysisConfig {
    cache: bool,
    max_modified_classes: usize,
    max_defpackage_signals: usize,
}
impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            cache: true,
            max_modified_classes: 80,
            max_defpackage_signals: 50,
        }
    }
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Output {
    color: String,
    language: String,
}
struct App {
    cli: Cli,
    cfg: Config,
    root: PathBuf,
    archive: PathBuf,
    data: PathBuf,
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
impl App {
    fn open(cli: Cli) -> Result<Self> {
        let cwd = std::env::current_dir()?;
        let supplied = cli
            .root
            .clone()
            .or_else(|| std::env::var_os("MAX_WATCH_ROOT").map(PathBuf::from));
        let start = supplied.as_deref().unwrap_or(&cwd);
        let conf = start
            .ancestors()
            .map(|d| d.join("max-watch.toml"))
            .find(|p| p.is_file());
        let cfg: Config = match &conf {
            Some(p) => toml::from_str(&fs::read_to_string(p)?)?,
            None => Config::default(),
        };
        ensure!(
            (1..=1440).contains(&cfg.monitor.interval_minutes),
            "interval_minutes: 1..1440"
        );
        let root = supplied
            .or_else(|| {
                cfg.root
                    .as_ref()
                    .map(|d| conf.as_ref().unwrap().parent().unwrap().join(d))
            })
            .or_else(|| {
                cwd.ancestors()
                    .find(|p| p.join("apks").is_dir())
                    .map(Path::to_owned)
            })
            .unwrap_or(cwd);
        let root = root.canonicalize().unwrap_or(root);
        #[cfg(windows)]
        let root = PathBuf::from(root.to_string_lossy().trim_start_matches(r"\\?\"));
        let archive = cli.archive.clone().unwrap_or_else(|| root.join("apks"));
        let project = root.join("MaxRust-Labs/max-watch");
        let data = cli.data.clone().unwrap_or_else(|| {
            if project.join("Cargo.toml").exists() {
                project.join("data")
            } else {
                root.join(".max-watch")
            }
        });
        Ok(Self {
            cli,
            cfg,
            root,
            archive,
            data,
        })
    }
    fn check(&self, sync: bool) -> Result<Value> {
        let files = archive::list(
            &self.archive,
            (!self.cli.force).then_some(self.data.as_path()),
        )?;
        let local = files.first().map(|f| &f.version);
        if self.cli.offline {
            ensure!(!sync, "sync требует сети");
            return Ok(json!({"local":local,"state":"offline","count":files.len()}));
        }
        let (remote, bytes, meta) = cdn::check()?;
        let state = status(&remote, local);
        let mut result = json!({"remote":remote,"local":local,"state":state,"probe_bytes":bytes,"meta":meta,"count":files.len(),"downloaded":false});
        if !sync || state == "rollback" && !self.cli.force {
            return Ok(result);
        }
        if !self.cli.force {
            if let Some(f) = files.iter().find(|f| f.version == remote) {
                let v = self.meta(f, true)?;
                archive::record(
                    &archive::db(&self.data)?,
                    &remote,
                    &f.path,
                    v["sha256"].as_str().unwrap(),
                )?;
                result["apk"] = v;
                return Ok(result);
            }
        }
        fs::create_dir_all(&self.archive)?;
        let tmp = cdn::download(&self.archive)?;
        apk::verify(tmp.path())?;
        ensure!(
            apk::inspect(tmp.path())? == remote,
            "Версия изменилась во время загрузки"
        );
        let sha = archive::hash(tmp.path())?;
        let mut dest = self.archive.join(format!("MAX {}.apk", remote.name));
        if dest.exists() {
            dest = self.archive.join(format!(
                "MAX {} ({}-{}).apk",
                remote.name,
                remote.code,
                &sha[..12]
            ))
        }
        if let Some(f) = files
            .iter()
            .find(|f| f.version == remote && archive::hash(&f.path).is_ok_and(|s| s == sha))
        {
            dest = f.path.clone()
        } else {
            tmp.persist_noclobber(&dest)?;
            result["downloaded"] = json!(true);
        }
        archive::record(&archive::db(&self.data)?, &remote, &dest, &sha)?;
        result["apk"] = json!({"path":dest,"sha256":sha,"verified":true});
        Ok(result)
    }
    fn files(&self) -> Result<Vec<archive::Local>> {
        let mut files = archive::list(
            &self.archive,
            (!self.cli.force).then_some(self.data.as_path()),
        )?;
        for id in [&self.cli.old, &self.cli.new].into_iter().flatten() {
            let path = PathBuf::from(id);
            if path.is_file()
                && !files
                    .iter()
                    .any(|f| f.path.canonicalize().ok() == path.canonicalize().ok())
            {
                files.push(archive::Local {
                    version: apk::inspect(&path)?,
                    path,
                })
            }
        }
        Ok(files)
    }
    fn run(&self) -> Result<Value> {
        match &self.cli.command {
            None | Some(Action::Check) => self.check(false),
            Some(Action::Sync) => self.check(true),
            Some(Action::Analyze) => self.analyze(
                !self.cli.offline && self.cli.new.is_none(),
                self.cli.features,
            ),
            Some(Action::Diff) => self.analyze(false, self.cli.features),
            Some(Action::Inventory | Action::Import) => self.inventory(
                &self.files()?,
                matches!(self.cli.command, Some(Action::Import)),
            ),
            Some(Action::History) => {
                Ok(json!({"history":archive::history(&archive::db(&self.data)?)?}))
            }
            Some(Action::Decompile { version }) => {
                let files = self.files()?;
                let f = select(&files, version.as_deref().or(self.cli.new.as_deref()), 0)?;
                let m = self.meta(f, true)?;
                let dir = self.dir(f, &m, &files);
                let mut w = vec![];
                self.prepare(f, &m, &dir, &mut w)?;
                Ok(json!({"dir":dir,"warnings":w}))
            }
            Some(Action::Doctor) => {
                let mut checks = json!({"root":self.root,"archive":self.archive,"sdk":apk::sdk().ok(),"jadx":work::jadx(&self.root).and_then(work::tool_version).ok(),"java":work::tool_version(std::process::Command::new("java")).ok(),"sqlite":rusqlite::version(),"telegram_configured":service::configured()});
                checks["apksigner"] =
                    json!(apk::sdk().is_ok_and(|p| p.join("lib/apksigner.jar").is_file()));
                checks["cdn"] = if self.cli.offline {
                    json!("offline")
                } else {
                    json!(cdn::check().ok().map(|x| x.0))
                };
                let mut w = vec![];
                for (k, msg) in [
                    ("sdk", "Укажите ANDROID_HOME"),
                    ("jadx", "Укажите JADX_PATH"),
                    ("java", "Добавьте Java в PATH"),
                    ("apksigner", "Установите SDK Build Tools"),
                    ("cdn", "Проверьте сеть"),
                ] {
                    if checks[k].is_null() || checks[k] == false {
                        w.push(msg)
                    }
                }
                Ok(json!({"checks":checks,"warnings":w}))
            }
            Some(Action::Watch {
                minutes,
                analyze,
                telegram,
                once,
            }) => service::watch(
                self,
                minutes.unwrap_or(self.cfg.monitor.interval_minutes),
                *analyze || self.cfg.monitor.auto_analyze,
                *telegram,
                *once,
            ),
            Some(Action::Web { port }) => service::web(self, *port),
            Some(Action::Telegram { test, dry_run }) => service::telegram(self, *test, *dry_run),
        }
    }
}
fn envelope(r: Result<Value>) -> Value {
    let mut v = r.unwrap_or_else(|e| json!({"errors":[format!("{e:#}")]}));
    v["schema_version"] = json!(1);
    v["tool_version"] = json!(env!("CARGO_PKG_VERSION"));
    for k in ["warnings", "errors"] {
        if v[k].is_null() {
            v[k] = json!([])
        }
    }
    v["status"] = json!(if v["errors"][0].is_string() {
        "failed"
    } else if v["warnings"][0].is_string() {
        "partial"
    } else {
        "complete"
    });
    v
}
fn main() {
    let json_mode = std::env::args_os().any(|x| x == "--json");
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) if json_mode && e.use_stderr() => {
            println!("{}", envelope(Err(e.into())));
            std::process::exit(1)
        }
        Err(e) => e.exit(),
    };
    let app = App::open(cli);
    let progress = if !json_mode
        && std::io::stderr().is_terminal()
        && app.as_ref().is_ok_and(|a| {
            !a.cli.quiet
                && matches!(
                    a.cli.command,
                    Some(Action::Analyze | Action::Diff | Action::Sync | Action::Decompile { .. })
                )
        }) {
        let p = indicatif::ProgressBar::new_spinner();
        p.set_message("MaxWatch · подготовка данных");
        p.enable_steady_tick(Duration::from_millis(100));
        Some(p)
    } else {
        None
    };
    let v = envelope(
        app.as_ref()
            .map_err(|e| anyhow::anyhow!("{e:#}"))
            .and_then(App::run),
    );
    if let Some(p) = progress {
        p.finish_and_clear()
    }
    if json_mode {
        println!("{v}")
    } else {
        report::display(&v, app.as_ref().ok())
    }
    match v["status"].as_str() {
        Some("failed") => std::process::exit(1),
        Some("partial") => std::process::exit(2),
        _ => {}
    }
}
#[test]
fn compare_versions() {
    let v = Version {
        name: "1".into(),
        code: 1,
    };
    assert_eq!(status(&v, None), "empty");
    assert_eq!(status(&v, Some(&v)), "current");
    assert_eq!(
        status(
            &v,
            Some(&Version {
                name: "2".into(),
                code: 2
            })
        ),
        "rollback"
    )
}
#[test]
fn cli_contract() {
    use clap::CommandFactory;
    Cli::command().debug_assert()
}
#[test]
#[ignore = "CDN + Android SDK"]
fn live_sync() -> Result<()> {
    let t = tempfile::tempdir()?;
    let app = App::open(Cli::parse_from([
        "max-watch",
        "--root",
        t.path().to_str().unwrap(),
        "sync",
    ]))?;
    let v = app.run()?;
    assert_eq!(v["downloaded"], true);
    assert_eq!(
        archive::hash(&archive::list(&app.archive, None)?[0].path)?,
        v["apk"]["sha256"]
    );
    Ok(())
}
