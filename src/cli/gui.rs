//! The GUI binds loopback only, and serves no page, asset or command to a
//! request without the token made for that run.
//!
//! Local browser GUI for the `ray` CLI.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command as ProcessCommand, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::*;

const GUI_HTML: &str = include_str!("gui.html");
const GUI_LOGO: &[u8] =
    include_bytes!("../../macos/Rayfish/Assets.xcassets/Logo.imageset/logo.png");
const GUI_CHAKRA_REGULAR: &[u8] =
    include_bytes!("../../macos/Rayfish/Fonts/ChakraPetch-Regular.ttf");
const GUI_CHAKRA_SEMIBOLD: &[u8] =
    include_bytes!("../../macos/Rayfish/Fonts/ChakraPetch-SemiBold.ttf");
const GUI_MONO: &[u8] = include_bytes!("../../macos/Rayfish/Fonts/IBMPlexMono-Regular.ttf");
const GUI_LOGO_FONT: &[u8] = include_bytes!("../../macos/Rayfish/Fonts/PressStart2P-Regular.ttf");
const MAX_BODY: usize = 64 * 1024;
const MAX_OUTPUT: usize = 256 * 1024;
/// Truncated JSON does not parse, so the dashboard gets a much higher limit.
const MAX_JSON_OUTPUT: usize = 8 * 1024 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Deserialize)]
struct RunRequest {
    args: Vec<String>,
    #[serde(default)]
    json: bool,
}

#[derive(Serialize)]
struct RunResponse {
    command: Vec<String>,
    status: i32,
    success: bool,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

pub(crate) fn cmd_gui(port: u16, no_open: bool) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).context("binding local GUI server")?;
    let addr = listener.local_addr()?;
    let token = gui_token();
    let url = format!("http://{addr}/?token={token}");
    let exe = std::env::current_exe().context("finding current ray executable")?;

    println!("rayfish GUI listening on {url}");
    std::io::stdout().flush()?;
    let launch = (!no_open).then(|| open_gui(&url)).flatten();

    for stream in listener.incoming() {
        let token = token.clone();
        let exe = exe.clone();
        let launch = launch.clone();
        match stream {
            Ok(stream) => {
                // Loopback, so Nagle costs far less here than it does on the
                // mesh, but this serves small request/response HTTP the same
                // way and there is no reason to wait on a coalescing timer.
                let _ = stream.set_nodelay(true);
                std::thread::spawn(move || {
                    if let Err(err) = handle_client(stream, &token, &exe, launch.as_deref()) {
                        eprintln!("gui request failed: {err:#}");
                    }
                });
            }
            Err(err) => eprintln!("gui connection failed: {err}"),
        }
    }
    Ok(())
}

/// The page the browser opens instead of the URL. The opener's arguments are
/// readable by every local user, and the URL holds the token.
struct LaunchFile {
    dir: Mutex<Option<tempfile::TempDir>>,
    path: std::path::PathBuf,
}

impl LaunchFile {
    fn create(base: &std::path::Path, url: &str) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("rayfish-gui-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let dir = builder.tempdir_in(base)?;
        let path = dir.path().join("open.html");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        writeln!(
            options.open(&path)?,
            "<!doctype html><meta charset=\"utf-8\"><title>rayfish</title>\
             <meta http-equiv=\"refresh\" content=\"0;url={url}\">\
             <a href=\"{url}\">Open the rayfish GUI</a>"
        )?;
        Ok(Self {
            dir: Mutex::new(Some(dir)),
            path,
        })
    }

    /// The argument for the opener. A URL, so it holds no spaces.
    fn target(&self) -> Option<String> {
        url::Url::from_file_path(&self.path).ok().map(String::from)
    }

    fn remove(&self) {
        if let Ok(mut dir) = self.dir.lock() {
            dir.take();
        }
    }
}

/// Snap and flatpak browsers read neither `/tmp` nor hidden directories, so on
/// Linux the file goes straight into the home directory. The macOS and Windows
/// temp directories are already private to the user.
fn launch_file(url: &str) -> Result<LaunchFile> {
    if cfg!(target_os = "linux")
        && let Some(home) = dirs::home_dir()
        && let Ok(launch) = LaunchFile::create(&home, url)
    {
        return Ok(launch);
    }
    LaunchFile::create(&std::env::temp_dir(), url)
}

/// Delete the launch file when a signal ends the server, which skips `Drop`.
/// Not on a hangup: to handle that would undo `nohup ray gui`.
fn remove_on_exit(launch: Arc<LaunchFile>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let (Ok(mut int), Ok(mut term)) = (
                signal(SignalKind::interrupt()),
                signal(SignalKind::terminate()),
            ) else {
                return;
            };
            tokio::select! {
                _ = int.recv() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        if tokio::signal::ctrl_c().await.is_err() {
            return;
        }
        launch.remove();
        std::process::exit(130);
    });
}

/// Hand the browser the launch file. The URL is printed too: an opener reports
/// success even when the browser cannot read the file.
fn open_gui(url: &str) -> Option<Arc<LaunchFile>> {
    let launch = match launch_file(url) {
        Ok(launch) => Arc::new(launch),
        Err(err) => {
            println!("Could not write the launch file ({err:#}). Open that URL in your browser.");
            return None;
        }
    };
    remove_on_exit(launch.clone());
    if launch.target().is_some_and(|target| open_url(&target)) {
        println!("If the page does not open, open that URL in your browser.");
    } else {
        println!("Open that URL in your browser.");
    }
    Some(launch)
}

fn gui_token() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

fn handle_client(
    mut stream: TcpStream,
    token: &str,
    exe: &std::path::Path,
    launch: Option<&LaunchFile>,
) -> Result<()> {
    let req = read_http_request(&mut stream)?;
    if req.method == "GET"
        && let Some((content_type, body)) = gui_asset(&req.path)
    {
        if !query_has_token(&req.target, token) {
            return respond_text(&mut stream, 403, "text/plain; charset=utf-8", "bad token");
        }
        return respond_bytes(&mut stream, 200, content_type, body);
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            if !query_has_token(&req.target, token) {
                return respond_text(&mut stream, 403, "text/plain; charset=utf-8", "bad token");
            }
            // The browser has the URL now.
            if let Some(launch) = launch {
                launch.remove();
            }
            let body = GUI_HTML.replace("__TOKEN__", token);
            respond_text(&mut stream, 200, "text/html; charset=utf-8", &body)
        }
        ("POST", "/run") => {
            if req.header("x-rayfish-token") != Some(token) {
                return respond_text(
                    &mut stream,
                    403,
                    "application/json",
                    r#"{"error":"bad token"}"#,
                );
            }
            let (status, response) = match run_request(exe, &req.body) {
                Ok(response) => (200, response),
                Err(err) => (
                    400,
                    RunResponse {
                        command: Vec::new(),
                        status: 1,
                        success: false,
                        stdout: String::new(),
                        stderr: format!("{err:#}"),
                        timed_out: false,
                    },
                ),
            };
            let body = serde_json::to_string(&response)?;
            respond_text(&mut stream, status, "application/json", &body)
        }
        _ => respond_text(&mut stream, 404, "text/plain; charset=utf-8", "not found"),
    }
}

fn run_request(exe: &std::path::Path, body: &[u8]) -> Result<RunResponse> {
    let run: RunRequest = serde_json::from_slice(body).context("invalid JSON body")?;
    run_ray_command(exe, prepare_ray_args(run.args, run.json)?)
}

fn gui_asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/logo.png" => Some(("image/png", GUI_LOGO)),
        "/fonts/chakra-regular.ttf" => Some(("font/ttf", GUI_CHAKRA_REGULAR)),
        "/fonts/chakra-semibold.ttf" => Some(("font/ttf", GUI_CHAKRA_SEMIBOLD)),
        "/fonts/mono.ttf" => Some(("font/ttf", GUI_MONO)),
        "/fonts/logo.ttf" => Some(("font/ttf", GUI_LOGO_FONT)),
        _ => None,
    }
}

fn prepare_ray_args(mut args: Vec<String>, json: bool) -> Result<Vec<String>> {
    args.retain(|arg| !arg.trim().is_empty());
    if args.first().is_some_and(|arg| arg == "ray") {
        args.remove(0);
    }
    if args.is_empty() {
        anyhow::bail!("enter a ray command");
    }
    let command = args
        .iter()
        .find(|arg| !arg.starts_with('-'))
        .map(String::as_str);
    if matches!(command, Some("gui" | "daemon" | "rootless")) {
        anyhow::bail!("the GUI cannot run `{}`", command.unwrap());
    }
    // These read a password from the terminal that runs the server, unless
    // 1Password holds the backup.
    let has = |names: &[&str]| args.iter().any(|arg| names.contains(&arg.as_str()));
    if command == Some("pair")
        && has(&["backup", "restore"])
        && !has(&["--1p", "--1password", "--op"])
    {
        anyhow::bail!("the GUI cannot ask for a password; run this command in a terminal");
    }
    // Appended, not prepended: `--json` is declared per-command now, so the
    // leading `ray --json <cmd>` form no longer parses. It is also only accepted
    // by the commands that render JSON, so a command that takes none is left
    // alone rather than handed a flag that would fail to parse.
    if json && command.is_some_and(help::supports_json) && !args.iter().any(|arg| arg == "--json") {
        args.push("--json".into());
    }
    Ok(args)
}

fn run_ray_command(exe: &std::path::Path, args: Vec<String>) -> Result<RunResponse> {
    #[cfg(target_os = "linux")]
    let args = inherit_instance(args, rayfish::instance::is_rootless());
    let mut command = ProcessCommand::new(exe);
    command.args(&args);
    let output = run_with_timeout(command, COMMAND_TIMEOUT)
        .with_context(|| format!("running ray {}", args.join(" ")))?;

    let timed_out = output.timed_out;
    let status = output
        .status
        .code()
        .unwrap_or(if timed_out { 124 } else { 1 });
    let limit = match args.iter().any(|arg| arg == "--json") {
        true => MAX_JSON_OUTPUT,
        false => MAX_OUTPUT,
    };
    Ok(RunResponse {
        command: args,
        status,
        success: output.status.success() && !timed_out,
        stdout: clamp_output(String::from_utf8_lossy(&output.stdout).into_owned(), limit),
        stderr: clamp_output(String::from_utf8_lossy(&output.stderr).into_owned(), limit),
        timed_out,
    })
}

struct TimedOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
}

/// Runs `command` with piped output, killing it after `timeout`.
///
/// Both pipes are drained on their own threads while the child runs. A child
/// that writes more than the pipe buffer (64 KiB on Linux) would otherwise
/// block on write and never exit, so it would always hit the timeout.
fn run_with_timeout(mut command: ProcessCommand, timeout: Duration) -> Result<TimedOutput> {
    let mut child = command
        // A child must not prompt on the server's terminal.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());

    // ponytail: fixed timeout; add streaming/cancel controls if long-running commands need them.
    let deadline = Instant::now() + timeout;
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status, false);
        }
        if Instant::now() >= deadline {
            // The child may exit between the check and the kill; `wait` below
            // reports whichever status it ended with.
            if let Err(err) = child.kill() {
                tracing::debug!("killing timed-out command: {err}");
            }
            break (child.wait()?, true);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    Ok(TimedOutput {
        status,
        stdout: join_drain(stdout)?,
        stderr: join_drain(stderr)?,
        timed_out,
    })
}

type Drain = Option<JoinHandle<std::io::Result<Vec<u8>>>>;

fn drain(pipe: Option<impl Read + Send + 'static>) -> Drain {
    pipe.map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            pipe.read_to_end(&mut buf)?;
            Ok(buf)
        })
    })
}

fn join_drain(handle: Drain) -> Result<Vec<u8>> {
    match handle {
        Some(handle) => Ok(handle
            .join()
            .map_err(|_| anyhow::anyhow!("output reader thread panicked"))??),
        None => Ok(Vec::new()),
    }
}

#[cfg(target_os = "linux")]
fn inherit_instance(mut args: Vec<String>, rootless: bool) -> Vec<String> {
    if !args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--rootless" | "--system"))
    {
        args.insert(0, if rootless { "--rootless" } else { "--system" }.into());
    }
    args
}

fn clamp_output(mut text: String, limit: usize) -> String {
    if text.len() > limit {
        let mut end = limit;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("\n... output truncated ...\n");
    }
    text
}

struct HttpRequest {
    method: String,
    target: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            anyhow::bail!("empty request");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_BODY {
            anyhow::bail!("request headers too large");
        }
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.lines();
    let first = lines.next().context("missing request line")?;
    let mut first_parts = first.split_whitespace();
    let method = first_parts.next().unwrap_or_default().to_string();
    let target = first_parts.next().unwrap_or_default().to_string();
    let path = target.split('?').next().unwrap_or("/").to_string();
    let headers = lines
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            Some((key.trim().to_string(), value.trim().to_string()))
        })
        .collect::<Vec<_>>();
    let content_len = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY {
        anyhow::bail!("request body too large");
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..buf.len().min(body_start + content_len)].to_vec();
    Ok(HttpRequest {
        method,
        target,
        path,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn query_has_token(target: &str, token: &str) -> bool {
    target
        .split_once('?')
        .map(|(_, query)| {
            query
                .split('&')
                .any(|part| part.strip_prefix("token=") == Some(token))
        })
        .unwrap_or(false)
}

fn respond_text(stream: &mut TcpStream, status: u16, content_type: &str, body: &str) -> Result<()> {
    respond_bytes(stream, status, content_type, body.as_bytes())
}

fn respond_bytes(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\
         \r\n\
        ",
        body.len()
    )?;
    stream.write_all(body)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_is_not_handed_the_token() {
        let base = tempfile::tempdir().unwrap();
        let url = "http://127.0.0.1:4000/?token=s3cret";
        let launch = LaunchFile::create(base.path(), url).unwrap();
        let target = launch.target().unwrap();
        assert!(!target.contains("s3cret"), "{target}");

        let path = url::Url::parse(&target).unwrap().to_file_path().unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains(url));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &std::path::Path| p.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }

        launch.remove();
        assert!(!path.exists());
        assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn commands_inherit_the_gui_instance_without_overriding_explicit_selectors() {
        let args = || vec!["status".into(), "--json".into()];
        assert_eq!(
            inherit_instance(args(), false),
            ["--system", "status", "--json"]
        );
        assert_eq!(
            inherit_instance(args(), true),
            ["--rootless", "status", "--json"]
        );
        for selector in ["--rootless", "--system"] {
            let args = vec!["status".into(), selector.into()];
            for rootless in [false, true] {
                assert_eq!(inherit_instance(args.clone(), rootless), args);
            }
        }
    }

    /// Output larger than the pipe buffer must not stall the child until the
    /// timeout: the pipes are drained while it runs.
    #[cfg(unix)]
    #[test]
    fn large_output_does_not_block_the_child() {
        let mut command = ProcessCommand::new("sh");
        command.args([
            "-c",
            "head -c 300000 /dev/zero; head -c 300000 /dev/zero >&2",
        ]);
        let output = run_with_timeout(command, Duration::from_secs(30)).unwrap();
        assert!(!output.timed_out);
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 300_000);
        assert_eq!(output.stderr.len(), 300_000);
    }

    #[test]
    fn prepare_args_strips_binary_name_and_appends_json() {
        let args = prepare_ray_args(vec!["ray".into(), "status".into()], true).unwrap();
        assert_eq!(args, ["status", "--json"]);
    }

    /// `--json` is declared per-command, so it has to trail the subcommand: the
    /// old leading form this used to build is now a parse error.
    #[test]
    fn prepare_args_appends_json_after_a_nested_action() {
        let args = prepare_ray_args(vec!["firewall".into(), "show".into()], true).unwrap();
        assert_eq!(args, ["firewall", "show", "--json"]);
    }

    /// A command that renders no JSON must be left alone. Handing it `--json`
    /// would now fail to parse instead of being quietly ignored.
    #[test]
    fn prepare_args_leaves_json_off_commands_that_do_not_take_it() {
        let args = prepare_ray_args(vec!["up".into()], true).unwrap();
        assert_eq!(args, ["up"]);
    }

    /// Fails only when the test itself has a stdin to leak: run it with a pipe.
    #[cfg(target_os = "linux")]
    #[test]
    fn child_commands_get_a_null_stdin() {
        let mut command = ProcessCommand::new("sh");
        command.args(["-c", "test \"$(readlink /proc/self/fd/0)\" = /dev/null"]);
        let output = run_with_timeout(command, Duration::from_secs(30)).unwrap();
        assert!(output.status.success());
    }

    #[test]
    fn output_is_cut_between_characters() {
        let text = format!("{}é", "a".repeat(MAX_OUTPUT - 1));
        let cut = clamp_output(text, MAX_OUTPUT);
        assert!(cut.starts_with("aaa") && cut.ends_with("... output truncated ...\n"));
    }

    #[test]
    fn a_refused_command_is_answered_with_a_json_error() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let body = r#"{"args":["daemon"]}"#;
        write!(
            client,
            "POST /run HTTP/1.1\r\nx-rayfish-token: t\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let (server, _) = listener.accept().unwrap();
        // The request line is what matters; an error here closes the socket.
        let _ = handle_client(server, "t", std::path::Path::new("ray"), None);
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply:?}");
        let (_, body) = reply.split_once("\r\n\r\n").unwrap();
        let body: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(body["success"], false);
        assert!(body["stderr"].as_str().unwrap().contains("daemon"));
    }

    #[test]
    fn prepare_args_blocks_commands_that_ask_for_a_password() {
        for args in [["pair", "backup"], ["pair", "restore"]] {
            let args = args.map(String::from).to_vec();
            assert!(prepare_ray_args(args, false).is_err());
        }
        for args in [["pair", "list", ""], ["pair", "backup", "--1p"]] {
            let args = args.map(String::from).to_vec();
            assert!(prepare_ray_args(args, false).is_ok());
        }
    }

    #[test]
    fn prepare_args_blocks_hidden_process_commands() {
        assert!(prepare_ray_args(vec!["daemon".into()], false).is_err());
        assert!(prepare_ray_args(vec!["--json".into(), "gui".into()], false).is_err());
        assert!(prepare_ray_args(vec!["rootless".into()], false).is_err());
    }

    #[test]
    fn the_dashboard_asks_for_managed_machines() {
        assert!(GUI_HTML.contains(r#"["status", "--machines"]"#));
    }

    /// Every command the page offers, as `ray` words with each `<name>`
    /// placeholder filled with `name`, or with a number for ids.
    fn offered_commands() -> Vec<Vec<String>> {
        let (_, rest) = GUI_HTML.split_once("const templates = [").unwrap();
        let (list, _) = rest.split_once("];").unwrap();
        let templates = list.split('"').skip(1).step_by(2);
        let buttons = GUI_HTML
            .split("data-run=\"")
            .skip(1)
            .filter_map(|tail| tail.split('"').next())
            .filter(|run| !run.contains('$'));
        templates
            .chain(buttons)
            .map(|line| {
                line.split_whitespace()
                    .map(|word| match word.trim_matches('\'') {
                        "<id>" | "<index>" => "1".to_string(),
                        word => word.trim_matches(['<', '>']).to_string(),
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn every_offered_command_parses() {
        let commands = offered_commands();
        assert!(commands.len() > 40, "{commands:?}");
        for words in commands {
            let line = std::iter::once("ray".to_string()).chain(words.clone());
            let matches = help::command()
                .try_get_matches_from(line)
                .unwrap_or_else(|err| panic!("{words:?}: {err}"));
            // `send file peer` parses too, with the file as the peer.
            if let Some(("send", send)) = matches.subcommand() {
                let peer = send.get_one::<String>("peer");
                assert_eq!(peer.map(String::as_str), Some("peer"), "{words:?}");
            }
        }
    }

    #[test]
    fn token_query_must_match() {
        assert!(query_has_token("/?token=abc", "abc"));
        assert!(!query_has_token("/?token=abcd", "abc"));
        assert!(!query_has_token("/", "abc"));
    }

    #[test]
    fn bundled_gui_assets_are_available() {
        for path in [
            "/logo.png",
            "/fonts/chakra-regular.ttf",
            "/fonts/chakra-semibold.ttf",
            "/fonts/mono.ttf",
            "/fonts/logo.ttf",
        ] {
            let (_, bytes) = gui_asset(path).expect("the GUI asset path is registered");
            assert!(!bytes.is_empty());
        }
        assert!(gui_asset("/missing").is_none());
    }
}
