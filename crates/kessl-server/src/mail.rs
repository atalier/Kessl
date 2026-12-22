//! Outgoing mail (SMTP, `KESSL_SMTP_URL`): plain-text messages, such as the link that confirms
//! a registration.

use crate::config::SmtpConfig;
use anyhow::{Context, Result};
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::time::Duration;

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl Mailer {
    pub fn new(cfg: &SmtpConfig) -> Result<Self> {
        // the URL holds a password: never in the error
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(&cfg.url)
            .map_err(|_| anyhow::anyhow!("KESSL_SMTP_URL is not a valid smtp:// or smtps:// URL"))?
            .timeout(Some(Duration::from_secs(20)))
            .build();
        let from = cfg.from.parse().with_context(|| format!("KESSL_SMTP_FROM is not a valid sender: {}", cfg.from))?;
        Ok(Self { transport, from })
    }

    pub async fn send(&self, to: &str, subject: &str, body: String) -> Result<()> {
        let message = Message::builder()
            .from(self.from.clone())
            .to(to.parse().with_context(|| format!("not a valid address: {to}"))?)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body)?;
        self.transport.send(message).await.with_context(|| format!("cannot send mail to {to}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    /// Just enough of an SMTP server to accept one message; returns what was sent as DATA.
    async fn fake_smtp(listener: tokio::net::TcpListener) -> String {
        let (socket, _) = listener.accept().await.unwrap();
        let (read, mut write) = socket.into_split();
        let mut lines = BufReader::new(read).lines();
        write.write_all(b"220 fake ESMTP\r\n").await.unwrap();
        let mut data = String::new();
        let mut in_data = false;
        while let Some(line) = lines.next_line().await.unwrap() {
            if in_data {
                if line == "." {
                    in_data = false;
                    write.write_all(b"250 queued\r\n").await.unwrap();
                } else {
                    data.push_str(&line);
                    data.push('\n');
                }
                continue;
            }
            let verb = line.split([' ', ':']).next().unwrap_or_default().to_uppercase();
            let reply: &[u8] = match verb.as_str() {
                "EHLO" | "HELO" => b"250 fake\r\n",
                "DATA" => {
                    in_data = true;
                    b"354 go on\r\n"
                }
                "QUIT" => {
                    write.write_all(b"221 bye\r\n").await.unwrap();
                    break;
                }
                _ => b"250 ok\r\n",
            };
            write.write_all(reply).await.unwrap();
        }
        data
    }

    #[tokio::test]
    async fn sends_plain_text() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(fake_smtp(listener));
        let cfg = SmtpConfig { url: format!("smtp://127.0.0.1:{port}"), from: "Kessl <noreply@test.invalid>".into() };
        let mailer = Mailer::new(&cfg).unwrap();
        mailer.send("someone@test.invalid", "Confirm your account", "Open this link.\n".into()).await.unwrap();
        let data = server.await.unwrap();
        assert!(data.contains("Subject: Confirm your account"), "{data}");
        assert!(data.contains("To: someone@test.invalid"), "{data}");
        assert!(data.contains("Open this link."), "{data}");
        assert!(data.contains("text/plain"), "{data}");
    }

    #[test]
    fn bad_settings() {
        let cfg = |url: &str, from: &str| SmtpConfig { url: url.into(), from: from.into() };
        assert!(Mailer::new(&cfg("http://example.org", "a@b.c")).is_err());
        let err = Mailer::new(&cfg("ftp://user:secret@example.org", "a@b.c")).err().unwrap();
        assert!(!format!("{err:#}").contains("secret"));
        assert!(Mailer::new(&cfg("smtp://localhost:25", "not an address")).is_err());
    }
}
