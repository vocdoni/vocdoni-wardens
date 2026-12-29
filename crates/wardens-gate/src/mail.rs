//! Mail transport and the one invitation template. Resend gets a `text` part only, so no link is
//! rewritten by click tracking; the outbox writes one `.json` per mail, for tests. Neither the
//! link nor the body is ever logged.
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

pub const SUBJECT: &str = "You are invited to vote";
pub const RESEND_URL: &str = "https://api.resend.com/emails";

pub enum Mailer {
    Resend {
        client: reqwest::Client,
        url: String,
        key: Zeroizing<String>,
        from: String,
    },
    Outbox {
        dir: PathBuf,
        seq: AtomicU64,
    },
}

impl Mailer {
    /// Sends one mail; the error is the provider's status or the IO error, never the body.
    pub async fn send(&self, to: &str, subject: &str, text: &str) -> Result<(), String> {
        match self {
            Mailer::Resend {
                client,
                url,
                key,
                from,
            } => {
                let body = serde_json::json!({ "from": from, "to": [to], "subject": subject, "text": text });
                let resp = client
                    .post(url)
                    .bearer_auth(key.as_str())
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.to_string())
                    .timeout(std::time::Duration::from_secs(15))
                    .send()
                    .await
                    .map_err(|e| format!("mail provider unreachable: {}", e.without_url()))?;
                if resp.status().is_success() {
                    Ok(())
                } else {
                    Err(format!("mail provider answered {}", resp.status().as_u16()))
                }
            }
            Mailer::Outbox { dir, seq } => {
                let mail = serde_json::json!({ "to": [to], "subject": subject, "text": text });
                let n = seq.fetch_add(1, Ordering::Relaxed);
                let path = dir.join(format!("{}-{n}.json", crate::now_ms()));
                write_private(&path, mail.to_string().as_bytes())
                    .await
                    .map_err(|e| format!("outbox: {e}"))
            }
        }
    }
}

#[cfg(unix)]
async fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let (path, bytes) = (path.to_path_buf(), bytes.to_vec());
    tokio::task::spawn_blocking(move || {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(&bytes)
    })
    .await
    .map_err(std::io::Error::other)?
}

/// The title quoted in a mail only if a mail client cannot turn it into a link: no `://`, no
/// `www.` and no `.` before a letter.
pub fn quotable_title(title: &str) -> Option<&str> {
    let lower = title.to_lowercase();
    let dotted = title
        .chars()
        .zip(title.chars().skip(1))
        .any(|(a, b)| a == '.' && b.is_alphabetic());
    (!lower.contains("://") && !lower.contains("www.") && !dotted).then_some(title)
}

/// The subject names the vote when the title is quotable; a control character (already refused
/// by metadata validation) falls back to the fixed subject, so no header can be injected.
pub fn invitation_subject(title: &str) -> String {
    match quotable_title(title) {
        Some(t) if !t.chars().any(char::is_control) => format!("{SUBJECT}: {t}"),
        _ => SUBJECT.to_string(),
    }
}

/// The fixed invitation body: the quoted title or "an election", the link, when voting closes, why the mail came
/// and where to report abuse.
pub fn invitation_text(title: &str, link: &str, closes: &str, abuse: &str) -> String {
    let what = match quotable_title(title) {
        Some(t) => format!("\"{t}\""),
        None => "an election".to_string(),
    };
    format!(
        "You are invited to vote in {what}.\n\n\
         Your personal voting link:\n{link}\n\n\
         Voting closes on {closes} (UTC).\n\n\
         The link is your key to vote: do not share it. You can change your vote with it until \
         voting ends.\n\n\
         You receive this mail because the organizer of this election entered your address. If \
         you did not expect it, ignore it, or report abuse to {abuse}.\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_subject_names_a_quotable_title_only() {
        assert_eq!(
            invitation_subject("Board 2027"),
            "You are invited to vote: Board 2027"
        );
        assert_eq!(invitation_subject("evil.com"), SUBJECT);
        assert_eq!(invitation_subject("http://x"), SUBJECT);
        assert_eq!(invitation_subject("a\r\nBcc: x"), SUBJECT);
    }

    #[test]
    fn a_title_a_mail_client_could_link_is_not_quoted() {
        for ok in ["Board 2027", "Vote 3.5 or 4", "Café — junta", "A. Smith"] {
            assert_eq!(quotable_title(ok), Some(ok), "{ok}");
        }
        for bad in [
            "evil.com",
            "Go to WWW.x",
            "http://x",
            "a.b",
            "vote at x.Org now",
            "ftp://y",
        ] {
            assert_eq!(quotable_title(bad), None, "{bad}");
        }
        let text = invitation_text(
            "evil.com",
            "http://vote.test/vote/1#2",
            "18 December 2026, 14:30",
            "abuse@x",
        );
        assert!(text.contains("in an election.") && !text.contains("evil"));
        assert!(text.contains("Voting closes on 18 December 2026, 14:30 (UTC).\n"));
    }
}
