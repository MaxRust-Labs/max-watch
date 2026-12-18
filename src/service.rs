use crate::*;
use reqwest::blocking::Client;
use tiny_http::{Header, Response, Server};
fn credentials() -> Result<(String, String)> {
    let token =
        std::env::var("MAX_WATCH_TELEGRAM_TOKEN").context("Задайте MAX_WATCH_TELEGRAM_TOKEN")?;
    let chat = std::env::var("MAX_WATCH_TELEGRAM_CHAT_ID")
        .context("Задайте MAX_WATCH_TELEGRAM_CHAT_ID")?;
    ensure!(
        chat.parse::<i64>().is_ok()
            && token.contains(':')
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":_-".contains(&b)),
        "Проверьте параметры Telegram"
    );
    Ok((token, chat))
}
pub fn configured() -> bool {
    credentials().is_ok()
}
fn api(method: &str, body: Value) -> Result<Value> {
    let (token, _) = credentials()?;
    let res = Client::builder()
        .timeout(Duration::from_secs(40))
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .post(format!("https://api.telegram.org/bot{token}/{method}"))
        .json(&body)
        .send()
        .map_err(|e| e.without_url())?;
    let v = res.json::<Value>().map_err(|e| e.without_url())?;
    ensure!(v["ok"] == true, "Telegram API: ошибка {}", v["error_code"]);
    Ok(v["result"].clone())
}
fn send(text: &str) -> Result<()> {
    api(
        "sendMessage",
        json!({"chat_id":credentials()?.1,"text":text.chars().take(3500).collect::<String>(),"link_preview_options":{"is_disabled":true}}),
    )?;
    Ok(())
}
fn message(v: &Value) -> String {
    let mut s = format!(
        "MAX Android · {} ({})\n{}\n{}",
        v["remote"]["name"].as_str().unwrap_or("—"),
        v["remote"]["code"],
        v["state"].as_str().unwrap_or("—"),
        cdn::URL
    );
    if let Some(summary) = v["analysis"]["summary"].as_object() {
        for k in ["opcodes", "feature_flags", "classes", "native_libraries"] {
            if let Some(row) = summary.get(k) {
                s += &format!(
                    "\n{k}  +{}  −{}  ~{}",
                    row["added"], row["removed"], row["changed"]
                )
            }
        }
    }
    s
}
pub fn telegram(a: &App, test: bool, dry: bool) -> Result<Value> {
    ensure!(!a.cli.offline || dry, "Telegram требует сети");
    if test || dry {
        let s = message(&a.check(false)?);
        if !dry {
            send(&s)?
        }
        return Ok(json!({"message":s,"sent":!dry}));
    }
    let (_, chat) = credentials()?;
    let mut offset = 0;
    loop {
        let updates = match api(
            "getUpdates",
            json!({"offset":offset,"timeout":25,"allowed_updates":["message"]}),
        ) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{e}");
                std::thread::sleep(Duration::from_secs(10));
                continue;
            }
        };
        for u in updates.as_array().into_iter().flatten() {
            offset = u["update_id"].as_i64().unwrap_or(offset) + 1;
            let m = &u["message"];
            if m["chat"]["id"].as_i64().map(|n| n.to_string()).as_deref() != Some(&chat) {
                continue;
            }
            let reply = match m["text"]
                .as_str()
                .unwrap_or("")
                .split('@')
                .next()
                .unwrap_or("")
            {
                "/version" | "/check" => a
                    .check(false)
                    .map(|v| message(&v))
                    .unwrap_or_else(|_| "CDN недоступен".into()),
                "/history" => history(a)?
                    .as_array()
                    .unwrap()
                    .iter()
                    .take(10)
                    .map(|x| format!("{} ({})", x["version_name"], x["version_code"]))
                    .collect::<Vec<_>>()
                    .join("\n"),
                "/diff" => reports(a)
                    .first()
                    .and_then(|r| r["summary"].get("feature_flags"))
                    .map(|v| format!("Последнее сравнение · флаги\n{v}"))
                    .unwrap_or_else(|| "Сравнений пока нет".into()),
                _ => {
                    "MaxWatch\n/version — версия MAX\n/history — архив\n/diff — последнее сравнение"
                        .into()
                }
            };
            if let Err(e) = send(if reply.is_empty() {
                "Архив пуст"
            } else {
                &reply
            }) {
                eprintln!("{e}")
            }
        }
    }
}
pub fn watch(a: &App, minutes: u64, analyze: bool, tg: bool, once: bool) -> Result<Value> {
    ensure!(!a.cli.offline, "watch требует сети");
    if tg {
        credentials()?;
    }
    let state = a.data.join("watch.json");
    loop {
        let r = (|| -> Result<Value> {
            let mut v = a.check(a.cfg.monitor.auto_download || analyze)?;
            let prev = read(&state).unwrap_or_default();
            let changed =
                v["downloaded"] == true || prev["remote"] != v["remote"] && !prev.is_null();
            if analyze
                && (changed
                    || prev["analysis"].is_null()
                    || prev["analysis"]["status"] == "partial")
            {
                v["analysis"] = a.analyze(false, a.cli.features || a.cfg.monitor.features)?;
            } else if analyze {
                v["analysis"] = prev["analysis"].clone()
            }
            if tg && (changed || prev["pending"] == true) {
                v["pending"] = json!(true);
                write(&state, v.to_string())?;
                send(&message(&v))?;
                v["pending"] = json!(false);
            }
            write(&state, v.to_string())?;
            Ok(v)
        })();
        if once {
            return r;
        }
        let v = envelope(r);
        if a.cli.json {
            println!("{v}")
        } else {
            report::display(&v, Some(a))
        }
        std::thread::sleep(Duration::from_secs(minutes * 60))
    }
}
fn history(a: &App) -> Result<Value> {
    archive::history(&archive::db(&a.data)?)
}
fn reports(a: &App) -> Vec<Value> {
    let mut paths = fs::read_dir(a.diffs())
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && p.file_name().unwrap().to_string_lossy().contains("_vs_")
        })
        .collect::<Vec<_>>();
    paths.sort_by_key(|p| std::cmp::Reverse(p.metadata().and_then(|m| m.modified()).ok()));
    paths.iter().take(15).filter_map(|p|read(p)).filter(|v|v.get("summary").is_some()).map(|v|json!({"comparison":v["comparison"],"summary":v["summary"],"artifacts":v["artifacts"],"status":v["status"]})).collect()
}
fn route(a: &App, path: &str, post: bool) -> Result<Value> {
    match (path, post) {
        ("/api/status", false) => a.check(false),
        ("/api/history", false) => {
            Ok(json!({"history":history(a)?,"reports":reports(a),"telegram":configured()}))
        }
        ("/api/inventory", false) => a.inventory(&a.files()?, false),
        ("/api/sync", true) => a.check(true),
        ("/api/analyze", true) => a.analyze(!a.cli.offline, false),
        ("/api/features", true) => a.analyze(!a.cli.offline, true),
        _ => bail!("Неизвестный маршрут"),
    }
}
pub fn web(a: &App, port: u16) -> Result<Value> {
    let addr = format!("127.0.0.1:{port}");
    let server = Server::http(&addr).map_err(|e| anyhow::anyhow!("{e}"))?;
    eprintln!("MaxWatch · http://{addr}");
    for req in server.incoming_requests() {
        let header = |k: &'static str| {
            req.headers()
                .iter()
                .find(|h| h.field.equiv(k))
                .map(|h| h.value.as_str())
        };
        let path = req.url();
        let post = req.method().as_str() == "POST";
        let allowed = header("Host") == Some(addr.as_str())
            && header("Origin").is_none_or(|o| o == format!("http://{addr}"))
            && (!post || header("X-Max-Watch") == Some("1"))
            && (post || req.method().as_str() == "GET");
        let (kind, body, code) = if !allowed {
            ("text/plain", "Forbidden".to_string(), 403)
        } else if path == "/" && !post {
            ("text/html", include_str!("dashboard.html").to_string(), 200)
        } else if path.starts_with("/report/") && !post {
            let name = path.trim_start_matches("/report/");
            let file = a.diffs().join(name);
            if name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && name.contains("_vs_")
                && name.ends_with(".md")
                && file.is_file()
                && !file.is_symlink()
            {
                (
                    "text/plain",
                    fs::read_to_string(file).unwrap_or_default(),
                    200,
                )
            } else {
                ("text/plain", "Not found".into(), 404)
            }
        } else {
            let v = envelope(route(a, path, post));
            let code = if v["status"] == "failed" { 400 } else { 200 };
            ("application/json", v.to_string(), code)
        };
        let mut res = Response::from_string(body).with_status_code(code);
        for (key,val)in [("Content-Type",format!("{kind}; charset=utf-8")),("Cache-Control","no-store".into()),("X-Content-Type-Options","nosniff".into()),("Content-Security-Policy","default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'".into())]{res.add_header(Header::from_bytes(key,val).unwrap())}
        let _ = req.respond(res);
    }
    Ok(json!({}))
}
#[test]
fn notification_contains_no_paths() {
    let s = message(&json!({"remote":{"name":"26.45.0","code":6960},"path":"SECRET"}));
    assert!(!s.contains("SECRET"));
    assert!(s.contains("6960"))
}
