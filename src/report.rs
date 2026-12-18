use crate::*;
use std::collections::BTreeMap;
use work::digest;
fn snippet(value: &Value) -> String {
    if let Some(t) = value.as_str() {
        return t.replace(['\r', '\n'], " ").replace('`', "'");
    }
    if let Some(n) = value.as_u64() {
        return n.to_string();
    }
    if let Some(v) = value.get("value").filter(|x| !x.is_array()) {
        return snippet(v);
    }
    if value.get("crc32").is_some() {
        return value.to_string();
    }
    if let Some(n) = value.get("size") {
        return format!("{n} B · {}", value["sha256"].as_str().unwrap_or_default());
    }
    if let Some(n) = value.get("index") {
        return format!(
            "{}[{}] · {} · default {} · поле {} · метод {}",
            value["array"].as_str().unwrap_or("?"),
            n,
            value["type"].as_str().unwrap_or("?"),
            value["default"].as_str().unwrap_or("?"),
            value["field"].as_str().unwrap_or("—"),
            value["method"].as_str().unwrap_or("—")
        );
    }
    if let Some(h) = value["header"].as_str() {
        return h.to_string();
    }
    value.to_string()
}
fn annotate(v: &Value) -> String {
    let mut s = String::new();
    if let Some(file) = v["file"].as_str() {
        s += &format!(
            "  - `{file}{}`\n",
            v.get("binding_line")
                .or_else(|| v.get("line"))
                .map(|n| format!(":{n}"))
                .unwrap_or_default()
        )
    }
    if let Some(note) = v["note"].as_str() {
        s += &format!("  - {note}\n")
    }
    for u in v["usages"].as_array().into_iter().flatten().take(12) {
        s += &format!(
            "  - `{}:{}` · `{}`\n",
            u["file"].as_str().unwrap_or(""),
            u["line"],
            u["code"].as_str().unwrap_or("")
        )
    }
    if let Some(terms) = v["value"].as_array() {
        s += &format!(
            "  - {}\n",
            terms
                .iter()
                .filter_map(Value::as_str)
                .take(25)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
    s
}
fn section(name: &str, d: &Value, limit: usize) -> String {
    let mut s = format!("## {name}\n\n");
    for (kind, title) in [
        ("added", "Добавлено"),
        ("removed", "Удалено"),
        ("changed", "Изменено"),
    ] {
        if let Some(items) = d[kind].as_object() {
            s += &format!("### {title} ({})\n\n", items.len());
            let mut rows = items.iter().collect::<Vec<_>>();
            if name == "classes" && kind == "changed" {
                rows.sort_by_key(|(_, v)| {
                    std::cmp::Reverse(
                        v["value"]["added"].as_array().map_or(0, Vec::len) * 3
                            + v["value"]["removed"].as_array().map_or(0, Vec::len),
                    )
                })
            }
            for (k, v) in rows.into_iter().take(limit) {
                if kind == "changed" {
                    s += &format!(
                        "- **`{k}`** · {} → {}\n",
                        snippet(&v["old"]),
                        snippet(&v["new"])
                    );
                    s += &annotate(&v["new"]);
                    for sign in ["added", "removed"] {
                        if let Some(lines) = v["normalized"][sign].as_array() {
                            for l in lines.iter().take(10) {
                                s += &format!(
                                    "  - {} `{}`\n",
                                    if sign == "added" { "+" } else { "−" },
                                    snippet(l)
                                );
                            }
                        }
                    }
                } else {
                    s += &format!("- **`{k}`** · {}\n", snippet(v));
                    s += &annotate(v);
                }
            }
            s.push('\n')
        }
    }
    s
}
fn features(base: &Path, result: &Value, cfg: &AnalysisConfig) -> Result<PathBuf> {
    let c = &result["changes"];
    let summary = &result["summary"];
    let header = format!(
        "# MAX {} → {}\n\n",
        result["comparison"]["old"]["version_name"], result["comparison"]["new"]["version_name"]
    );
    let mut files = [
        header.clone(),
        header.clone(),
        header.clone(),
        header.clone(),
        header.clone(),
        header.clone(),
    ];
    for (k, d) in c.as_object().unwrap() {
        if k.starts_with("values")
            || matches!(
                k.as_str(),
                "resource_files"
                    | "activities"
                    | "services"
                    | "providers"
                    | "receivers"
                    | "deeplinks"
                    | "permissions"
            )
        {
            files[1] += &section(k, d, usize::MAX)
        }
    }
    files[2] += &section("feature_flags", &c["feature_flags"], usize::MAX);
    files[3] += &section(
        "classes",
        &json!({"added":c["classes"]["added"],"removed":c["classes"]["removed"]}),
        usize::MAX,
    );
    files[4] += &section(
        "classes",
        &json!({"changed":c["classes"]["changed"]}),
        cfg.max_modified_classes,
    );
    let mut signals = result["signals"]
        .as_object()
        .unwrap()
        .iter()
        .collect::<Vec<_>>();
    signals.sort_by_key(|(_, v)| {
        std::cmp::Reverse(
            v.as_array()
                .unwrap()
                .iter()
                .map(|s| if s["kind"] == "link" { 4 } else { 2 })
                .sum::<usize>(),
        )
    });
    for (k, v) in signals.iter().take(cfg.max_defpackage_signals) {
        files[5] += &format!("## {k}\n\n`{v}`\n\n")
    }
    let mut groups = BTreeMap::<String, Vec<Value>>::new();
    let mut refs = BTreeMap::<String, String>::new();
    for action in ["added", "changed"] {
        for (k, v) in c["classes"][action].as_object().into_iter().flatten() {
            let terms = v["value"]
                .as_array()
                .or_else(|| v["value"]["added"].as_array());
            let module = k.split('.').nth(2).unwrap_or(k);
            for t in terms.into_iter().flatten().filter_map(Value::as_str) {
                if let Some(key) = t.strip_prefix("R.string.") {
                    refs.insert(key.into(), module.into());
                }
            }
        }
    }
    for g in [
        "classes",
        "values/strings",
        "feature_flags",
        "resource_files",
        "opcodes",
    ] {
        for action in ["added", "changed"] {
            for (k, v) in c[g][action].as_object().into_iter().flatten() {
                let module = if g == "classes" {
                    k.split('.').nth(2).unwrap_or(k).to_string()
                } else if g == "feature_flags" && v["usages"][0]["file"].is_string() {
                    v["usages"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|u| u["file"].as_str())
                        .find(|p| !p.starts_with("defpackage/"))
                        .and_then(|p| p.split('/').nth(2))
                        .unwrap_or_else(|| k.split('-').next().unwrap_or(k))
                        .to_string()
                } else if let Some(module) = refs.get(k) {
                    module.clone()
                } else {
                    k.split(['_', '-', '/']).next().unwrap_or(k).to_lowercase()
                };
                groups.entry(module.to_lowercase()).or_default().push(json!({"category":g,"action":action,"key":k,"file":v.get("file").unwrap_or(&v["new"]["file"]),"line":v["line"]}));
            }
        }
    }
    let mut clusters = groups
        .into_iter()
        .map(|(name, items)| json!({"name":name,"score":items.len(),"signals":items}))
        .collect::<Vec<_>>();
    clusters.sort_by_key(|c| std::cmp::Reverse(c["score"].as_u64()));
    files[0] += "## Кандидаты для проверки по исходникам\n\n";
    for c in &clusters {
        files[0] += &format!(
            "- **{}** · {} сигналов · `{}`\n",
            c["name"], c["score"], c["signals"][0]["key"]
        )
    }
    for (i, name) in [
        "00_index",
        "01_strings_and_resources",
        "02_pms_flags_and_usages",
        "03_new_classes",
        "04_modified_classes",
        "05_defpackage_signals",
    ]
    .iter()
    .enumerate()
    {
        write(&base.join(format!("{name}.md")), &files[i])?
    }
    let path = base.join("manifest.json");
    write(
        &path,
        serde_json::to_vec_pretty(
            &json!({"old":result["comparison"]["old"],"new":result["comparison"]["new"],"out_dir":base,"clusters":clusters,"summary":{"added_strings":summary["values/strings"]["added"],"changed_strings":summary["values/strings"]["changed"],"removed_strings":summary["values/strings"]["removed"],"added_pms":summary["feature_flags"]["added"],"removed_pms":summary["feature_flags"]["removed"],"added_classes":summary["classes"]["added"],"modified_classes_with_signal":summary["classes"]["changed"],"defpackage_signal_files":signals.len()}}),
        )?,
    )?;
    Ok(path)
}
fn markdown(v: &Value) -> String {
    let mut s = format!(
        "# MAX {} → {}\n\n",
        v["comparison"]["old"]["version_name"], v["comparison"]["new"]["version_name"]
    );
    for w in v["warnings"].as_array().into_iter().flatten() {
        s += &format!("> {w}\n\n")
    }
    s += "## Сборки\n\n| Параметр | Старая | Новая |\n|---|---|---|\n";
    for k in [
        "package",
        "version_name",
        "version_code",
        "min_sdk",
        "target_sdk",
        "abis",
        "size_bytes",
        "sha256",
        "certificate",
        "dir",
    ] {
        s += &format!(
            "|{k}|{}|{}|\n",
            snippet(&v["comparison"]["old"][k]),
            snippet(&v["comparison"]["new"][k])
        );
    }
    s += "\n## Integrity\n\n| Ключ | Старая | Новая |\n|---|---|---|\n";
    for (k, item) in v["integrity"]["old"].as_object().into_iter().flatten() {
        s += &format!(
            "|{k}|{}|{}|\n",
            snippet(item),
            snippet(&v["integrity"]["new"][k])
        );
    }
    s += "\n## Изменения\n\n| Раздел | Добавлено | Удалено | Изменено |\n|---|---:|---:|---:|\n";
    for (k, d) in v["summary"].as_object().unwrap() {
        s += &format!("|{k}|{}|{}|{}|\n", d["added"], d["removed"], d["changed"])
    }
    s.push('\n');
    for (k, d) in v["changes"].as_object().unwrap() {
        if k == "zip" {
            continue;
        }
        if d.get("new_lines").is_some() {
            s += &format!("## {k} · изменения\n\n");
            for (key, sign) in [("old_lines", "−"), ("new_lines", "+")] {
                for l in d[key].as_array().into_iter().flatten() {
                    s += &format!("- {sign} {} · {}\n", l["line"], snippet(&l["code"]))
                }
            }
        } else {
            s += &section(k, d, usize::MAX)
        }
    }
    for key in ["UserAgent", "CallsSdkInitializer"] {
        for side in ["old", "new"] {
            let x = &v["source"][side][key];
            if let Some(t) = x["text"].as_str() {
                s += &format!("## {key} · {side} · {}\n\n```java\n{t}\n```\n\n", x["file"])
            }
        }
    }
    s
}
impl App {
    pub fn diffs(&self) -> PathBuf {
        std::env::var_os("MAX_WATCH_DIFFS")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.root.join("diffs"))
    }
    pub fn analyze(&self, online: bool, deep: bool) -> Result<Value> {
        let mut warnings = vec![];
        let remote = if online {
            match self.check(true) {
                Ok(v) => v,
                Err(e) => {
                    warnings.push(format!(
                        "Синхронизация не выполнена, локальный анализ: {e:#}"
                    ));
                    Value::Null
                }
            }
        } else {
            Value::Null
        };
        let files = self.files()?;
        let mut inv = self.inventory(&files, false)?;
        let out = self.diffs();
        let inventory = out.join("inventory.json");
        write(&inventory, serde_json::to_vec_pretty(&inv)?)?;
        let b = select(&files, self.cli.new.as_deref(), 0)?;
        let prev = if self.cli.old.is_none() {
            files
                .iter()
                .position(|f| f.version.code < b.version.code)
                .unwrap_or(files.len())
        } else {
            0
        };
        if prev >= files.len() {
            warnings.push("Нет предыдущей сборки для сравнения".into());
            return Ok(
                json!({"warnings":warnings,"inventory":inv,"remote":remote,"artifacts":{"inventory":inventory}}),
            );
        }
        let a = select(&files, self.cli.old.as_deref(), prev)?;
        for (f, automatic) in [(a, self.cli.old.is_none()), (b, self.cli.new.is_none())] {
            if automatic {
                let options = inv["apks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|row| row["version_code"] == f.version.code)
                    .count();
                ensure!(
                    options <= 1,
                    "Несколько APK с кодом {}. Укажите точный путь.",
                    f.version.code
                )
            }
        }
        let mut left = self.meta(a, true)?;
        let mut right = self.meta(b, true)?;
        let dir1 = self.dir(a, &left, &files);
        let dir2 = self.dir(b, &right, &files);
        let pair = format!(
            "{}_vs_{}",
            dir1.file_name().unwrap().to_string_lossy(),
            dir2.file_name().unwrap().to_string_lossy()
        );
        fs::create_dir_all(&self.data)?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.data.join("analysis.lock"))?;
        lock.try_lock().context("Уже выполняется анализ")?;
        for (file, m, d) in [(a, &mut left, &dir1), (b, &mut right, &dir2)] {
            if let Err(e) = self.prepare(file, m, d, &mut warnings) {
                warnings.push(format!("{}: {e:#}", file.path.display()))
            }
            m["dir"] = json!(d);
            if dir1 == dir2 {
                break;
            }
        }
        if dir1 == dir2 {
            right = left.clone();
        }
        if warnings.is_empty() {
            inv = self.inventory(&files, false)?;
            write(&inventory, serde_json::to_vec_pretty(&inv)?)?;
        }
        let file = out.join(format!("{pair}.json"));
        let md = out.join(format!("{pair}.md"));
        let dossier = out.join(format!("features_{pair}"));
        let key = digest(&format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            env!("CARGO_PKG_VERSION"),
            left["sha256"],
            right["sha256"],
            work::stamp(&dir1.join("sources")),
            work::stamp(&dir2.join("sources")),
            work::stamp(&dir1.join(".max-watch.json")),
            work::stamp(&dir2.join(".max-watch.json")),
            deep,
            self.cfg.analysis.max_modified_classes,
            self.cfg.analysis.max_defpackage_signals
        ));
        let cached = if self.cfg.analysis.cache
            && !self.cli.force
            && md.exists()
            && (!deep || dossier.join("manifest.json").is_file())
        {
            read(&file).filter(|v| v["cache_key"] == key && v["warnings"] == json!([]))
        } else {
            None
        };
        let hit = cached.is_some();
        let mut v = if let Some(c) = cached {
            c
        } else {
            let mut v = analysis::compare([(a, &dir1), (b, &dir2)], deep, &mut warnings)?;
            let mut affected = vec![];
            for (k, module) in [
                ("opcodes", "max-proto"),
                ("integrity", "max-integrity"),
                ("feature_flags", "max-client"),
            ] {
                if v["summary"][k]
                    .as_object()
                    .is_some_and(|o| o.values().any(|n| n.as_u64().unwrap_or_default() > 0))
                {
                    affected.push(module)
                }
            }
            v["review_modules"] = json!(affected);
            v["comparison"] = json!({"old":left,"new":right});
            v["cache_key"] = json!(key);
            v["artifacts"] = json!({"inventory":inventory,"details":file,"report":md});
            if deep {
                v["artifacts"]["features"] = json!(features(&dossier, &v, &self.cfg.analysis)?)
            }
            v
        };
        v["cached"] = json!(hit);
        v["remote"] = remote;
        v["inventory"] = json!({"apk_count":inv["apks"].as_array().unwrap().len(),"decompiled_count":inv["decompiled"].as_array().unwrap().len()});
        v["warnings"] = json!(warnings);
        v = envelope(Ok(v));
        if !hit {
            write(&md, markdown(&v))?;
            write(&file, serde_json::to_vec_pretty(&v)?)?;
        }
        if !self.cli.full {
            for k in ["changes", "signals", "integrity", "source", "cache_key"] {
                v.as_object_mut().unwrap().remove(k);
            }
        }
        Ok(v)
    }
}
pub fn display(v: &Value, app: Option<&App>) {
    let enabled = app.is_some_and(|a| !a.cli.no_color && a.cfg.output.color != "never")
        && std::io::stdout().is_terminal();
    let quiet = app.is_some_and(|a| a.cli.quiet);
    if !quiet {
        println!(
            "\n  {}  /  v{}\n",
            console::style("MAX WATCH")
                .bold()
                .cyan()
                .force_styling(enabled),
            env!("CARGO_PKG_VERSION")
        )
    }
    let mut table = comfy_table::Table::new();
    table.load_preset(comfy_table::presets::NOTHING);
    if v.get("state").is_some() {
        for (key, label) in [("remote", "MAX Android"), ("local", "Архив")] {
            if let Some(n) = v[key]["name"].as_str() {
                table.add_row([label.to_owned(), format!("{n} ({})", v[key]["code"])]);
            }
        }
        let label = match v["state"].as_str().unwrap_or("") {
            "current" => "Актуально",
            "update" => "Доступна новая версия",
            "empty" => "Архив пуст",
            "rollback" => "На CDN более старая сборка",
            "offline" => "Локально",
            _ => "Сборка изменилась",
        };
        table.add_row(["Статус", label]);
        if let Some(n) = v["meta"]["size_bytes"].as_u64() {
            table.add_row(["Размер".into(), format!("{:.2} MiB", n as f64 / 1048576.)]);
        }
        if let Some(d) = v["meta"]["last_modified"].as_str() {
            table.add_row(["Обновлено", d]);
        }
        if let Some(p) = v["apk"]["path"].as_str() {
            table.add_row(["APK", p]);
        }
    } else if let Some(s) = v["summary"].as_object() {
        println!(
            "  {} → {}  {}\n",
            v["comparison"]["old"]["version_name"],
            v["comparison"]["new"]["version_name"],
            if v["cached"] == true {
                "из кеша"
            } else {
                ""
            }
        );
        table.set_header(["Раздел", "+", "−", "Изм."]);
        for (k, x) in s {
            table.add_row([
                k.to_string(),
                x["added"].to_string(),
                x["removed"].to_string(),
                x["changed"].to_string(),
            ]);
        }
    } else if let Some(rows) = v["history"].as_array().or_else(|| v["apks"].as_array()) {
        table.set_header(["Версия", "Код", "APK"]);
        for r in rows {
            table.add_row([
                r["version_name"].as_str().unwrap().to_owned(),
                r["version_code"].to_string(),
                r["path"].as_str().unwrap().to_owned(),
            ]);
        }
    } else {
        println!("{}", serde_json::to_string_pretty(v).unwrap());
        return;
    }
    println!("{table}");
    if let Some(a) = v["artifacts"].as_object() {
        for (k, p) in a {
            println!("  {k}  {}", p.as_str().unwrap_or(""))
        }
    }
    for w in v["warnings"].as_array().into_iter().flatten() {
        println!("  ! {w}")
    }
}

#[test]
fn dossier_preserves_review() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let review = tmp.path().join("REPORT.md");
    write(&review, "review")?;
    let v = json!({"signals":{},"changes":{},"summary":{},"comparison":{"old":{"version_name":"1"},"new":{"version_name":"2"}}});
    let manifest = features(tmp.path(), &v, &AnalysisConfig::default())?;
    assert!(manifest.exists());
    assert_eq!(fs::read_to_string(review)?, "review");
    Ok(())
}
