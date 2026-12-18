use crate::{archive::Local, *};
use rayon::prelude::*;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap as Map, BTreeSet as Set};
use std::sync::LazyLock;
use walkdir::WalkDir;
macro_rules! re {
    ($s:literal) => {{
        static R: LazyLock<Regex> = LazyLock::new(|| Regex::new($s).unwrap());
        &*R
    }};
}
type Items = Map<String, Value>;
#[derive(Default)]
struct Snapshot {
    groups: Map<String, Items>,
    literals: Map<String, Vec<(String, usize)>>,
    uses: Map<String, Vec<Value>>,
    special: Items,
}
impl Snapshot {
    fn put(&mut self, group: &str, key: &str, v: Value) {
        self.groups
            .entry(group.into())
            .or_default()
            .insert(key.into(), v);
    }
    fn binary(&mut self, f: &Local) -> Result<()> {
        let mut z = zip::ZipArchive::new(std::io::BufReader::new(fs::File::open(&f.path)?))?;
        for i in 0..z.len() {
            let mut e = z.by_index(i)?;
            if e.is_dir() {
                continue;
            }
            let n = e.name().to_owned();
            self.put("zip", &n, json!({"size":e.size(),"crc32":e.crc32()}));
            let kind = if n.ends_with(".dex") {
                "dex"
            } else if n.ends_with(".so") {
                "native_libraries"
            } else if n.starts_with("res/raw") {
                "raw"
            } else if n.starts_with("assets/") {
                "assets"
            } else {
                continue;
            };
            let mut sha = Sha256::new();
            std::io::copy(&mut e, &mut sha)?;
            self.put(
                kind,
                &n,
                json!({"size":e.size(),"sha256":hex::encode(sha.finalize())}),
            );
        }
        for abi in ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"] {
            let b = max_integrity::apk::baseline_from_apks(&f.path, &[], abi)?;
            self.put("integrity", "sigHash", json!(hex::encode(b.sig_hash)));
            self.put("integrity", "dexMeta", json!(hex::encode(b.dex_meta)));
            self.put(
                "integrity",
                &format!("soMeta ({abi})"),
                json!(hex::encode(b.so_meta)),
            );
        }
        let dump = apk::badging(&f.path)?;
        for line in dump.lines() {
            if let Some((kind, rest)) = line.split_once(':') {
                if matches!(
                    kind,
                    "uses-permission"
                        | "uses-permission-sdk-23"
                        | "uses-feature"
                        | "uses-feature-not-required"
                        | "uses-implied-feature"
                ) {
                    self.put(
                        if kind.contains("permission") {
                            "permissions"
                        } else {
                            "features"
                        },
                        rest.split('\'').nth(1).unwrap_or(rest),
                        json!(line),
                    );
                }
            }
        }
        Ok(())
    }
    fn resources(&mut self, base: &Path, deep: bool) -> Result<()> {
        let text = fs::read_to_string(base.join("AndroidManifest.xml"))?;
        let doc = roxmltree::Document::parse(&text)?;
        for n in doc.descendants().filter(|n| n.is_element()) {
            let group = match n.tag_name().name() {
                "activity" | "activity-alias" => "activities",
                "service" => "services",
                "provider" => "providers",
                "receiver" => "receivers",
                "data" => "deeplinks",
                _ => continue,
            };
            let attrs = n
                .attributes()
                .map(|a| (a.name(), a.value()))
                .collect::<Map<_, _>>();
            let key = attrs
                .get("name")
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{attrs:?}"));
            self.put(group, &key, json!(attrs));
        }
        if !deep {
            return Ok(());
        }
        let res = base.join("res");
        for lang in ["values", "values-en"] {
            for kind in ["strings", "plurals"] {
                let p = res.join(lang).join(format!("{kind}.xml"));
                if !p.is_file() {
                    continue;
                }
                let s = fs::read_to_string(p)?;
                let xml = roxmltree::Document::parse(&s)?;
                for n in xml.root_element().children().filter(|n| n.is_element()) {
                    if let Some(k) = n.attribute("name") {
                        if re!(r"^(abc_|m3_|mtrl_|material_|exo_|common_google_play_services_|fcm_|androidx_|status_bar_|call_notification_|search_menu_|character_counter_|password_toggle_|clear_text_|exposed_dropdown_|fab_transformation_|hide_bottom_view_|bottomsheet_|item_view_|path_password_|com\.google\.|google_|gcm_|firebase_|v7_preference_|expand_button_|preference_copied|summary_collapsed_|fallback_menu_)").is_match(k)||matches!(k,"project_id"|"default_web_client_id"|"not_set"|"copy"|"copy_toast_msg"){continue}
                        let value = n
                            .descendants()
                            .filter(|v| v.is_text())
                            .map(|v| {
                                format!(
                                    "{}{}",
                                    v.parent()
                                        .and_then(|a| a.attribute("quantity"))
                                        .unwrap_or_default(),
                                    v.text().unwrap_or("").trim()
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" ");
                        self.put(&format!("{lang}/{kind}"),k,json!({"value":value,"file":format!("resources/res/{lang}/{kind}.xml"),"line":xml.text_pos_at(n.range().start).row}));
                    }
                }
            }
        }
        for e in WalkDir::new(res).min_depth(2).max_depth(2) {
            let e = e?;
            let k = e
                .path()
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy();
            if matches!(
                k.split('-').next(),
                Some("drawable" | "raw" | "layout" | "xml")
            ) && e.file_type().is_file()
            {
                self.put(
                    "resource_files",
                    &format!("{k}/{}", e.file_name().to_string_lossy()),
                    json!(true),
                )
            }
        }
        Ok(())
    }
    fn protocol(&mut self, path: &str, s: &str) {
        let vars = re!(r"\bshort\s+(\w+)\s*=\s*(-?\d+)\s*;")
            .captures_iter(s)
            .map(|c| (c[1].to_owned(), c[2].to_owned()))
            .collect::<Map<_, _>>();
        for (i, line) in s.lines().enumerate() {
            for c in re!(
                r#"new\s+\w+\("([A-Z0-9_]+)",\s*(?:\(short\)\s*)?-?\w+,\s*(?:\(short\)\s*)?(-?\w+)"#
            )
            .captures_iter(line)
            {
                if let Ok(code) = vars.get(&c[2]).map_or(&c[2], String::as_str).parse::<i64>() {
                    self.put(
                        "opcodes",
                        &c[1],
                        json!({"value":code,"file":path,"line":i+1}),
                    );
                }
            }
        }
    }
    fn flags(&mut self, path: &str, s: &str) {
        let mut keys = vec![];
        let mut bools = Map::new();
        let mut bytes = Map::new();
        let mut vars = Map::new();
        let mut bound = Map::new();
        let mut array = "Ja".to_string();
        let class = path.rsplit('/').next().unwrap().trim_end_matches(".java");
        let lines = s.lines().collect::<Vec<_>>();
        for (i, line) in lines.iter().enumerate() {
            if line.contains("\"debug-mode\"") {
                if let Some(c) = re!(r"\[\]\s+(\w+)\s*=\s*\{").captures(line) {
                    array = c[1].to_owned()
                }
                for c in
                    re!(r#"new\s+\w+\(\w+\.class,\s*"([^"]+)",\s*"([^"]+)""#).captures_iter(line)
                {
                    let idx = keys.len();
                    keys.push(c[1].to_owned());
                    self.put("feature_flags",&c[1],json!({"index":idx,"array":array,"class":class,"getter":&c[2],"file":path,"line":i+1}));
                }
            }
            if let Some(c) = re!(r"\b(\w+)\s*=\s*Boolean\.(TRUE|FALSE);").captures(line) {
                bools.insert(c[1].to_owned(), c[2].to_lowercase());
            }
            if let Some(c) = re!(r"final\s+byte\s+(\w+)\s*=\s*(-?\d+)").captures(line) {
                bytes.insert(c[1].to_owned(), c[2].to_owned());
            }
            if let Some(c)=re!(r"(\w+)\s*=\s*new\s+\w+\(this,\s*(.+?),\s*(?:true|false),\s*(?:true|false),\s*\w+\.a\(([^)]+)\.class\)").captures(line){
 let block=lines[i..lines.len().min(i+75)].join("\n");
 let note=re!(r"switch\s*\((\w+)\)").captures(&block).and_then(|sw|bytes.get(&sw[1])).and_then(|idx|re!(r#"case\s+(-?\d+)\s*:\s*return\s+"([^"]+)""#).captures_iter(&block).find(|case|&case[1]==idx).map(|case|case[2].to_owned()));
 vars.insert(c[1].to_owned(),(c[2].to_owned(),c[3].to_owned(),note));
 }
            if let Some(c) = re!(r"(\w+)\.b\(\w+\[(\d+)\]\);").captures(line) {
                if let Some(key) = keys.get(c[2].parse::<usize>().unwrap_or(usize::MAX)) {
                    let v = self
                        .groups
                        .get_mut("feature_flags")
                        .unwrap()
                        .get_mut(key)
                        .unwrap();
                    if let Some((d, t, note)) = vars.get(&c[1]) {
                        v["default"] = json!(d);
                        if let Some(val) = bools.get(d) {
                            v["resolved"] = json!(val)
                        }
                        v["type"] = json!(t);
                        v["note"] = json!(note)
                    }
                    v["binding_line"] = json!(i + 1);
                    bound.insert(c[1].to_owned(), (key.clone(), i));
                }
            }
            if let Some(c) = re!(r"this\.(\w+)\s*=\s*(\w+);").captures(line) {
                if let Some((k, n)) = bound.get(&c[2]) {
                    if i <= n + 3 {
                        self.groups
                            .get_mut("feature_flags")
                            .unwrap()
                            .get_mut(k)
                            .unwrap()["field"] = json!(&c[1])
                    }
                }
            }
        }
        for c in re!(r"public final \w+\s+(\w+)\(\)\s*\{\s*return this\.\w+\.a\(\w+\[(\d+)\]\);")
            .captures_iter(s)
        {
            if let Some(k) = keys.get(c[2].parse::<usize>().unwrap_or(usize::MAX)) {
                self.groups
                    .get_mut("feature_flags")
                    .unwrap()
                    .get_mut(k)
                    .unwrap()["method"] = json!(&c[1])
            }
        }
    }
}
fn meaningful(s: &str) -> bool {
    s.chars().any(char::is_alphabetic)
        && !re!(r"^(?:0x[0-9a-fA-F]+|-?\d+(?:\.\d+)?|L[A-Za-z0-9_/$]+;)$").is_match(s)
        && !(s.chars().count() <= 5
            && s.chars().any(char::is_lowercase)
            && !s.chars().any(char::is_uppercase)
            && !s.contains(['_', '-', ' ']))
}
fn metadata_token(s: &str) -> bool {
    if s.len() < 4 {
        return false;
    }
    if s.starts_with('L') && s.ends_with(';') {
        return ["Lone/me/", "Lru/oneme/", "Lru/ok/", "Lone/video/"]
            .iter()
            .any(|k| s.starts_with(k));
    }
    re!(r"^[A-Za-z_][A-Za-z0-9_.-]*$").is_match(s)
}
fn tokens(line: &str) -> impl Iterator<Item = &str> {
    re!(r#""((?:[^"\\]|\\.){4,180})""#)
        .captures_iter(line)
        .map(|c| c.get(1).unwrap().as_str())
        .filter(|s| meaningful(s))
}
fn scan(path: &str, s: &str, version: &str, deep: bool) -> Snapshot {
    let mut a = Snapshot::default();
    if path.ends_with("CallsSdkInitializer.java") {
        a.special
            .insert("CallsSdkInitializer".into(), json!({"file":path,"text":s}));
    }
    if path.starts_with("defpackage/") {
        if s.contains("\"AUTH_LOGIN_CHECK_PASSWORD\"")
            && s.contains("\"MSG_DELETE\"")
            && s.contains("\"NOTIF_STORIES_UPDATE\"")
        {
            a.protocol(path, s)
        }
        if s.contains("Lone/me/sdk/prefs/PmsProperty;") && s.contains("\"debug-mode\"") {
            a.flags(path, s);
            return a;
        }
        if s.contains(&format!("\"{version}\""))
            && (s.contains("Android") || s.contains("ONEME") || s.contains("appVersion"))
        {
            let score = if s.contains("Android %s") && s.contains("Build.VERSION") {
                3
            } else if s.contains("Android") {
                2
            } else {
                1
            };
            a.special.insert(
                "UserAgent".into(),
                json!({"file":path,"score":score,"text":s}),
            );
        }
    } else if ["one/me/", "ru/oneme/", "one/video/", "ru/ok/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
        && !path.contains("/sdk_private/wts/")
    {
        let mut terms = Set::new();
        let mut normalized = Vec::new();
        for l in s.lines().map(str::trim).filter(|l| {
            !l.starts_with("import ")
                && !l.starts_with("package ")
                && !l.starts_with("//")
                && !l.starts_with("/*")
        }) {
            if l.contains("@Metadata(") {
                if let Some(c) = re!(r"d2\s*=\s*\{([^}]*)\}").captures(l) {
                    for m in re!(r#""([^"]+)""#).captures_iter(&c[1]) {
                        if metadata_token(&m[1]) {
                            terms.insert(format!("symbol:{}", &m[1]));
                        }
                    }
                }
                continue;
            }
            terms.extend(
                tokens(l)
                    .filter(|t| *t != version)
                    .map(|t| format!("string:{t}"))
                    .chain(
                        re!(r"\bR\.(string|drawable|id|raw|layout|color|dimen|plurals)\.\w+")
                            .find_iter(l)
                            .map(|m| m.as_str().to_string()),
                    ),
            );
            if let Some(c) =
                re!(r"\b(?:public|protected|private)\s+[\w<>\[\], ?]+\s+([a-zA-Z_]\w{3,})\s*\(")
                    .captures(l)
            {
                terms.insert(format!("symbol:{}", &c[1]));
            }
            if deep && l.len() < 400 && (l.contains("R.") || l.contains('"')) {
                normalized.push(re!(r"\b[a-z]\w{0,2}\d*\b").replace_all(l, "_").into_owned());
            }
        }
        let name = path.trim_end_matches(".java").replace('/', ".");
        let package = name.rsplit_once('.').map(|x| x.0).unwrap_or("");
        a.put("packages", package, json!(true));
        let header = s
            .lines()
            .find(|l| l.contains(" class ") || l.contains(" interface "))
            .unwrap_or("");
        a.put(
            "classes",
            &name,
            json!({"file":path,"header":header,"value":terms,"normalized":normalized}),
        );
    }
    if deep && s.len() < 1_500_000 {
        for (i, l) in s.lines().enumerate() {
            if l.contains("@Metadata(") || l.trim_start().starts_with("/*") {
                continue;
            }
            if path.starts_with("defpackage/") && l.contains('"') {
                for t in tokens(l) {
                    let v = a.literals.entry(t.into()).or_default();
                    if v.len() < 5 {
                        v.push((path.into(), i + 1))
                    }
                }
            }
            if l.contains('[') && (l.contains("].") || l.contains(".a(")) {
                for c in re!(r"(\w+)\.(\w+)\[(\d+)\]").captures_iter(l) {
                    a.uses.entry(c[0].to_owned()).or_default().push(json!({"file":path,"line":i+1,"code":l.trim().chars().take(400).collect::<String>()}));
                }
            }
        }
    }
    a
}

fn collect(f: &Local, dir: &Path, deep: bool, warnings: &mut Vec<String>) -> Result<Snapshot> {
    let mut data = Snapshot::default();
    data.binary(f)?;
    let root = dir.join("sources");
    if !root.is_dir() {
        warnings.push(format!("Нет исходников {}", dir.display()));
        return Ok(data);
    }
    if let Err(e) = data.resources(&dir.join("resources"), deep) {
        warnings.push(format!("Ресурсы {}: {e}", dir.display()))
    }
    let mut files = WalkDir::new(&root)
        .into_iter()
        .filter_map(|e| match e {
            Ok(e) => Some(e),
            Err(e) => {
                warnings.push(e.to_string());
                None
            }
        })
        .filter(|e| e.path().extension().is_some_and(|x| x == "java"))
        .collect::<Vec<_>>();
    files.sort_by(|a, b| a.path().cmp(b.path()));
    for chunk in files.chunks(1024) {
        let batch = chunk
            .par_iter()
            .map(|e| -> Result<Snapshot> {
                let rel = e
                    .path()
                    .strip_prefix(&root)?
                    .to_string_lossy()
                    .replace('\\', "/");
                if ![
                    "defpackage/",
                    "one/me/",
                    "ru/oneme/",
                    "one/video/",
                    "ru/ok/",
                ]
                .iter()
                .any(|k| rel.starts_with(k))
                    && !rel.ends_with("CallsSdkInitializer.java")
                    && !deep
                {
                    return Ok(Snapshot::default());
                }
                let buf = fs::read(e.path()).with_context(|| rel.clone())?;
                Ok(scan(
                    &rel,
                    &String::from_utf8_lossy(&buf),
                    &f.version.name,
                    deep,
                ))
            })
            .collect::<Vec<_>>();
        for item in batch {
            let a = match item {
                Ok(a) => a,
                Err(e) => {
                    warnings.push(e.to_string());
                    continue;
                }
            };
            for (k, v) in a.groups {
                data.groups.entry(k).or_default().extend(v)
            }
            for (k, v) in a.literals {
                let l = data.literals.entry(k).or_default();
                l.extend(v.into_iter().take(5 - l.len()))
            }
            for (k, v) in a.uses {
                data.uses.entry(k).or_default().extend(v)
            }
            for (key, v) in a.special {
                if data
                    .special
                    .get(&key)
                    .is_none_or(|x| x["score"].as_u64() < v["score"].as_u64())
                {
                    data.special.insert(key, v);
                }
            }
        }
    }
    if let Some(flags) = data.groups.get_mut("feature_flags") {
        for flag in flags.values_mut() {
            let key = format!(
                "{}.{}[{}]",
                flag["class"].as_str().unwrap(),
                flag["array"].as_str().unwrap(),
                flag["index"]
            );
            flag["usages"] = json!(data.uses.remove(&key).unwrap_or_default());
        }
    }
    for k in [
        "opcodes",
        "feature_flags",
        "UserAgent",
        "CallsSdkInitializer",
    ] {
        if !data.groups.contains_key(k) && !data.special.contains_key(k) {
            warnings.push(format!("{}: не найден {k}", dir.display()))
        }
    }
    Ok(data)
}
fn flag_signature(v: &Value) -> (String, Vec<String>) {
    let kind = match v["type"].as_str().unwrap_or_default() {
        t @ ("Integer" | "Long" | "Float" | "Double" | "Boolean" | "String" | "List" | "Set"
        | "Map") => t,
        _ => "object",
    };
    let expr = v["resolved"]
        .as_str()
        .or_else(|| v["default"].as_str())
        .unwrap_or_default();
    let literals =
        re!(r#""[^"]*"|\b(?:true|false|null|TRUE|FALSE)\b|(?:^|[\s(,=])(-?\d+(?:\.\d+)?[Lf]?)\b"#)
            .captures_iter(expr)
            .map(|c| {
                c.get(1)
                    .unwrap_or(c.get(0).unwrap())
                    .as_str()
                    .to_lowercase()
            })
            .collect();
    (kind.to_owned(), literals)
}
fn same(group: &str, x: &Value, y: &Value) -> bool {
    if group == "feature_flags" {
        return flag_signature(x) == flag_signature(y);
    }
    if group == "classes" {
        let left = x["value"].as_array().unwrap();
        let right = y["value"].as_array().unwrap();
        return !right.iter().any(|v| !left.contains(v))
            && !left.iter().any(|v| {
                v.as_str().is_some_and(|t| t.starts_with("string:")) && !right.contains(v)
            });
    }
    if x.get("value").is_some() {
        return x["value"] == y["value"];
    }
    x == y
}
fn delta(group: &str, old: &Items, new: &Items) -> Value {
    let mut added = Items::new();
    let mut removed = Items::new();
    let mut changed = Items::new();
    for (k, v) in new {
        match old.get(k) {
            None => {
                added.insert(k.clone(), v.clone());
            }
            Some(o) if !same(group, o, v) => {
                let mut d = json!({"old":o,"new":v});
                if group == "classes" {
                    for key in ["value", "normalized"] {
                        let terms = |a: &Value| {
                            a[key]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect::<Set<_>>()
                        };
                        let (a, b) = (terms(o), terms(v));
                        d[key] = json!({"added":b.difference(&a).take(50).collect::<Vec<_>>(),"removed":a.difference(&b).take(50).collect::<Vec<_>>()});
                        d["old"].as_object_mut().unwrap().remove(key);
                        d["new"].as_object_mut().unwrap().remove(key);
                    }
                }
                changed.insert(k.clone(), d);
            }
            _ => {}
        }
    }
    for (k, v) in old {
        if !new.contains_key(k) {
            removed.insert(k.clone(), v.clone());
        }
    }
    json!({"added":added,"removed":removed,"changed":changed})
}
pub fn compare(
    pair: [(&Local, &Path); 2],
    deep: bool,
    warnings: &mut Vec<String>,
) -> Result<Value> {
    let [a, b] = pair;
    let x = collect(a.0, a.1, deep, warnings)?;
    let y = collect(b.0, b.1, deep, warnings)?;
    let mut details = json!({});
    let mut summary = json!({});
    let empty = Items::new();
    let groups = x
        .groups
        .keys()
        .chain(y.groups.keys())
        .map(String::as_str)
        .chain([
            "opcodes",
            "feature_flags",
            "classes",
            "activities",
            "services",
            "receivers",
            "providers",
            "permissions",
            "features",
            "assets",
            "raw",
            "dex",
            "native_libraries",
        ])
        .collect::<Set<_>>();
    for k in groups {
        let left = x.groups.get(k);
        let right = y.groups.get(k);
        if (left.is_none() || right.is_none())
            && matches!(k, "opcodes" | "feature_flags" | "classes")
        {
            summary[k] = json!({"status":"unavailable"});
            continue;
        }
        if (!a.1.join("sources").exists() || !b.1.join("sources").exists())
            && !matches!(
                k,
                "permissions"
                    | "zip"
                    | "features"
                    | "dex"
                    | "native_libraries"
                    | "assets"
                    | "raw"
                    | "integrity"
            )
        {
            continue;
        }
        let d = delta(k, left.unwrap_or(&empty), right.unwrap_or(&empty));
        for action in ["added", "removed", "changed"] {
            summary[k][action] = json!(d[action].as_object().unwrap().len())
        }
        details[k] = d;
    }
    for k in ["CallsSdkInitializer", "UserAgent"] {
        let (old, new) = (&x.special.get(k), &y.special.get(k));
        if let (Some(a), Some(b)) = (old, new) {
            let before = a["text"].as_str().unwrap_or_default();
            let after = b["text"].as_str().unwrap_or_default();
            let keep = |s: &str| {
                s.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect::<Set<_>>()
            };
            let (l, r) = (keep(before), keep(after));
            let lines = |a: &str, other: &Set<String>| {
                a.lines()
                    .enumerate()
                    .filter(|(_, l)| !l.trim().is_empty() && !other.contains(l.trim()))
                    .map(|(i, l)| json!({"line":i+1,"code":l.trim()}))
                    .collect::<Vec<_>>()
            };
            let added = lines(after, &l);
            let removed = lines(before, &r);
            summary[k] = json!({"added":added.len(),"removed":removed.len(),"changed":usize::from(before!=after)});
            details[k] = json!({"new_lines":added,"old_lines":removed,"old_file":a["file"],"new_file":b["file"]});
        } else {
            summary[k] = json!({"status":"unavailable"})
        }
    }
    if let (Some(old), Some(new)) = (x.groups.get("feature_flags"), y.groups.get("feature_flags")) {
        let raw = new
            .iter()
            .filter_map(|(key, n)| {
                let o = old.get(key)?;
                (same("feature_flags", o, n)
                    && (o["type"] != n["type"] || o["default"] != n["default"]))
                    .then(|| (key, json!({"old":o,"new":n})))
            })
            .collect::<Map<_, _>>();
        details["feature_flags"]["unconfirmed_expressions"] = json!(raw);
    }
    let mut signals = Map::<String, Vec<Value>>::new();
    if deep && a.1.join("sources").is_dir() && b.1.join("sources").is_dir() {
        for (s, locs) in &y.literals {
            if x.literals.contains_key(s) || s == &a.0.version.name || s == &b.0.version.name {
                continue;
            }
            let kind = if s.contains("://") {
                "link"
            } else if re!(r"^[\w.-]+$").is_match(s) {
                "key"
            } else {
                "text"
            };
            for (file, line) in locs {
                signals
                    .entry(file.clone())
                    .or_default()
                    .push(json!({"line":line,"value":s,"kind":kind}));
            }
        }
        signals.retain(|_, v| v.len() <= 80);
    }
    Ok(
        json!({"summary":summary,"changes":details,"signals":signals,"source":{"old":x.special,"new":y.special},"integrity":{"old":x.groups["integrity"],"new":y.groups["integrity"]}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn op() {
        let mut a = Snapshot::default();
        a.protocol("x", "short v = 24;\nnew a(\"MSG_DELETE\", 1, (short) v)");
        assert_eq!(a.groups["opcodes"]["MSG_DELETE"]["value"], 24)
    }
    #[test]
    fn moved() {
        assert!(same(
            "opcodes",
            &json!({"value":1,"line":1}),
            &json!({"value":1,"line":2})
        ))
    }
    #[test]
    fn obfuscation() {
        let s = scan(
            "one/me/Test.java",
            "public class A {\nString x=\"meaningful\";\n}",
            "1",
            true,
        );
        assert_eq!(
            s.groups["classes"]["one.me.Test"]["value"][0],
            "string:meaningful"
        )
    }
}

#[test]
fn semantic_flags() {
    assert!(same(
        "feature_flags",
        &json!({"type":"a8","default":"new a8()"}),
        &json!({"type":"d2","default":"new d2()"})
    ));
    assert!(!same(
        "feature_flags",
        &json!({"type":"Boolean","resolved":"true"}),
        &json!({"type":"Boolean","resolved":"false"})
    ));
}
#[test]
fn stable_comparison() {
    let mut rows = Items::new();
    rows.insert("x".into(), json!({"value":["a","b"]}));
    let v = delta("classes", &rows, &rows);
    for k in ["added", "removed", "changed"] {
        assert_eq!(v[k], json!({}))
    }
}
