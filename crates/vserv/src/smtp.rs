// SPDX-License-Identifier: AGPL-3.0-only

//! A small SMTP client for notification mail: implicit TLS (465), STARTTLS (587) or plain (a local
//! relay), AUTH PLAIN, one recipient per message, UTF-8 plain text.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub host: String,
    pub port: u16,
    /// tls | starttls | none
    pub tls: String,
    pub user: String,
    pub password: String,
    pub from: String,
}

struct Conn<S: Read + Write> {
    s: S,
}

impl<S: Read + Write> Conn<S> {
    fn line(&mut self) -> Result<String, String> {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match self.s.read(&mut b) {
                Ok(0) => return Err("connection closed".into()),
                Ok(_) => {
                    if b[0] == b'\n' {
                        break;
                    }
                    if b[0] != b'\r' {
                        out.push(b[0]);
                    }
                    if out.len() > 4096 {
                        return Err("reply too long".into());
                    }
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Reads one (possibly multi-line) reply and returns its code and text.
    fn reply(&mut self) -> Result<(u16, String), String> {
        let mut text = String::new();
        loop {
            let l = self.line()?;
            let code: u16 = l.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| format!("bad reply: {l}"))?;
            text.push_str(l.get(4..).unwrap_or(""));
            text.push('\n');
            if l.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, text));
            }
        }
    }

    fn expect(&mut self, ok: &[u16]) -> Result<String, String> {
        let (code, text) = self.reply()?;
        if ok.contains(&code) {
            Ok(text)
        } else {
            Err(format!("{code} {}", text.trim()))
        }
    }

    fn cmd(&mut self, line: &str, ok: &[u16]) -> Result<String, String> {
        self.s.write_all(format!("{line}\r\n").as_bytes()).map_err(|e| e.to_string())?;
        self.s.flush().map_err(|e| e.to_string())?;
        self.expect(ok)
    }
}

fn clean(v: &str) -> String {
    v.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

fn encoded_subject(v: &str) -> String {
    if v.is_ascii() {
        clean(v)
    } else {
        format!("=?UTF-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(clean(v)))
    }
}

/// The message as sent after DATA: headers, a blank line, dot-stuffed body, the end marker.
pub fn message(from: &str, to: &str, subject: &str, body: &str, now: chrono::DateTime<chrono::Utc>) -> String {
    let mut m = format!(
        "From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
        clean(from),
        clean(to),
        encoded_subject(subject),
        now.to_rfc2822()
    );
    for l in body.replace("\r\n", "\n").split('\n') {
        if l.starts_with('.') {
            m.push('.');
        }
        m.push_str(l);
        m.push_str("\r\n");
    }
    m.push_str(".\r\n");
    m
}

fn session<S: Read + Write>(c: &mut Conn<S>, cfg: &Config, to: &str, subject: &str, body: &str) -> Result<(), String> {
    if !cfg.user.is_empty() {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("\0{}\0{}", cfg.user, cfg.password));
        c.cmd(&format!("AUTH PLAIN {token}"), &[235]).map_err(|e| format!("login failed: {e}"))?;
    }
    c.cmd(&format!("MAIL FROM:<{}>", clean(&cfg.from)), &[250])?;
    c.cmd(&format!("RCPT TO:<{}>", clean(to)), &[250, 251])?;
    c.cmd("DATA", &[354])?;
    let m = message(&cfg.from, to, subject, body, chrono::Utc::now());
    c.s.write_all(m.as_bytes()).map_err(|e| e.to_string())?;
    c.s.flush().map_err(|e| e.to_string())?;
    c.expect(&[250])?;
    let _ = c.cmd("QUIT", &[221]);
    Ok(())
}

// ring is the provider ureq already uses; its post-quantum note does not matter for mail relays.
#[allow(deprecated)]
fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CFG: std::sync::OnceLock<Result<Arc<rustls::ClientConfig>, String>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    })
    .clone()
}

fn wrap(tcp: TcpStream, host: &str) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(tls_config()?, name).map_err(|e| e.to_string())?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

/// Sends one message. Blocking.
pub fn send(cfg: &Config, to: &str, subject: &str, body: &str) -> Result<(), String> {
    if cfg.host.is_empty() || cfg.from.is_empty() {
        return Err("mail is not set up (host and from address)".into());
    }
    if !to.contains('@') {
        return Err(format!("not a mail address: {to}"));
    }
    let port = if cfg.port == 0 {
        match cfg.tls.as_str() {
            "tls" => 465,
            "none" => 25,
            _ => 587,
        }
    } else {
        cfg.port
    };
    let addr =
        (cfg.host.as_str(), port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("mail host not found")?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(Duration::from_secs(20))).map_err(|e| e.to_string())?;
    let ehlo = "EHLO vserv";
    match cfg.tls.as_str() {
        "tls" => {
            let mut c = Conn { s: wrap(tcp, &cfg.host)? };
            c.expect(&[220])?;
            c.cmd(ehlo, &[250])?;
            session(&mut c, cfg, to, subject, body)
        }
        "none" => {
            let mut c = Conn { s: tcp };
            c.expect(&[220])?;
            c.cmd(ehlo, &[250])?;
            session(&mut c, cfg, to, subject, body)
        }
        _ => {
            let mut c = Conn { s: tcp };
            c.expect(&[220])?;
            let caps = c.cmd(ehlo, &[250])?;
            if !caps.to_ascii_uppercase().contains("STARTTLS") {
                return Err("the mail server does not offer STARTTLS".into());
            }
            c.cmd("STARTTLS", &[220])?;
            let mut c = Conn { s: wrap(c.s, &cfg.host)? };
            c.cmd(ehlo, &[250])?;
            session(&mut c, cfg, to, subject, body)
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Mutex;

    pub type Mails = Arc<Mutex<Vec<(String, String)>>>;

    /// A fake plain SMTP server that records each message's (rcpt, data).
    pub fn fake_server() -> (u16, Mails) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut w) = s else { continue };
                let mut r = BufReader::new(w.try_clone().unwrap());
                let _ = w.write_all(b"220 fake\r\n");
                let (mut rcpt, mut data, mut in_data) = (String::new(), String::new(), false);
                loop {
                    let mut l = String::new();
                    if r.read_line(&mut l).unwrap_or(0) == 0 {
                        break;
                    }
                    if in_data {
                        if l == ".\r\n" {
                            in_data = false;
                            g.lock().unwrap().push((rcpt.clone(), data.clone()));
                            let _ = w.write_all(b"250 ok\r\n");
                        } else {
                            data.push_str(&l);
                        }
                        continue;
                    }
                    let u = l.to_ascii_uppercase();
                    let resp: &[u8] = if u.starts_with("EHLO") {
                        b"250-fake\r\n250 AUTH PLAIN\r\n"
                    } else if u.starts_with("AUTH") {
                        b"235 ok\r\n"
                    } else if u.starts_with("RCPT") {
                        rcpt = l.trim().trim_start_matches("RCPT TO:").to_string();
                        b"250 ok\r\n"
                    } else if u.starts_with("DATA") {
                        in_data = true;
                        b"354 go\r\n"
                    } else if u.starts_with("QUIT") {
                        let _ = w.write_all(b"221 bye\r\n");
                        break;
                    } else {
                        b"250 ok\r\n"
                    };
                    let _ = w.write_all(resp);
                }
            }
        });
        (port, got)
    }

    #[test]
    fn sends_through_a_plain_relay() {
        let (port, got) = fake_server();
        let cfg = Config {
            host: "127.0.0.1".into(),
            port,
            tls: "none".into(),
            user: "u".into(),
            password: "p".into(),
            from: "vserv@example.com".into(),
        };
        send(&cfg, "kim@example.com", "실행 실패: nginx", "line1\n.dot line").unwrap();
        let g = got.lock().unwrap();
        assert_eq!(g[0].0, "<kim@example.com>");
        assert!(g[0].1.contains("Subject: =?UTF-8?B?"));
        assert!(g[0].1.contains("\r\n..dot line\r\n"), "dot stuffing: {}", g[0].1);
        assert!(send(&cfg, "not-an-address", "s", "b").is_err());
        let m = message("a@x\r\nBcc: e@x", "b@x", "s\r\nX: y", "b", chrono::Utc::now());
        assert!(!m.contains("\r\nBcc:") && !m.contains("\r\nX: y"), "no header injection");
    }
}
