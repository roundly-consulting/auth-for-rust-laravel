//! The notification mails (PHP `AuthenticationNotification::toMail`): the translated lines, laid
//! out as Laravel's `MailMessage` does (lines before the action are the intro, lines after it the
//! outro), then rendered to HTML and text.

use std::fmt::Write as _;

use laravel::mail::{Mailable, Message};
use package_toolkit_for_rust_laravel::translation;
use serde::Serialize;

use crate::NAMESPACE;
use crate::data::NotificationData;
use crate::enums::NotificationType;

/// A notification's button. `Debug` leaves the link out: it carries a sign-in or reset token.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct MailAction {
    /// The button text.
    pub text: String,
    /// The link.
    pub url: String,
}

/// A notification's content, in `MailMessage`'s shape. `Debug` prints the subject and line counts
/// only: the lines may carry a one-time code.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct MailContent {
    /// The subject.
    pub subject: String,
    /// The lines before the button.
    pub intro: Vec<String>,
    /// The button.
    pub action: Option<MailAction>,
    /// The lines after the button.
    pub outro: Vec<String>,
}

impl std::fmt::Debug for MailAction {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MailAction")
            .field("text", &self.text)
            .field("url", &"[redacted]")
            .finish()
    }
}

impl std::fmt::Debug for MailContent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MailContent")
            .field("subject", &self.subject)
            .field("intro", &format_args!("[{} lines]", self.intro.len()))
            .field("action", &self.action)
            .field("outro", &format_args!("[{} lines]", self.outro.len()))
            .finish()
    }
}

impl MailContent {
    fn line(&mut self, line: String) {
        if self.action.is_none() {
            self.intro.push(line);
        } else {
            self.outro.push(line);
        }
    }

    /// The HTML body: a plain, inline-styled layout.
    #[must_use]
    pub fn html(&self) -> String {
        let mut html = String::from(
            "<!DOCTYPE html><html><body style=\"font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#2d3748;\">",
        );
        for line in &self.intro {
            let _ = write!(html, "<p>{}</p>", escape(line));
        }
        if let Some(action) = &self.action {
            let _ = write!(
                html,
                "<p><a href=\"{}\" style=\"display:inline-block;padding:8px 18px;background:#2d3748;color:#fff;border-radius:4px;text-decoration:none;\">{}</a></p>",
                escape(&action.url),
                escape(&action.text)
            );
        }
        for line in &self.outro {
            let _ = write!(html, "<p>{}</p>", escape(line));
        }
        html.push_str("</body></html>");
        html
    }

    /// The text body.
    #[must_use]
    pub fn text(&self) -> String {
        let mut lines: Vec<String> = self.intro.clone();
        if let Some(action) = &self.action {
            lines.push(format!("{}: {}", action.text, action.url));
        }
        lines.extend(self.outro.iter().cloned());
        lines.join("\n\n")
    }

    /// The message.
    pub fn message(&self) -> Message {
        Message::new()
            .subject(self.subject.clone())
            .html(self.html())
            .text(self.text())
    }
}

fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#039;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// A translated line of the package (`authentication::<key>`), else the key.
pub(crate) fn line(key: &str, replace: &[(&str, &str)]) -> String {
    let full = format!("{NAMESPACE}::{key}");
    if translation::has(&full) {
        translation::trans_with(&full, replace)
    } else {
        full
    }
}

fn minutes_left(data: &NotificationData) -> i64 {
    data.expires_at.map_or(0, |at| {
        let seconds = at.as_second() - laravel::now().timestamp().as_second();
        // PHP: max(1, (int) ceil(seconds / 60)).
        let minutes = seconds.div_euclid(60) + i64::from(seconds.rem_euclid(60) != 0);
        minutes.max(1)
    })
}

/// The content of `kind` for `data`, in the current locale.
#[must_use]
pub fn render(kind: NotificationType, data: &NotificationData) -> MailContent {
    let key = format!("notifications.{}", kind.as_str());
    let copy = if data.actor.is_some() && kind.actor_aware() {
        format!("{key}.by_actor")
    } else {
        key.clone()
    };
    let app = laravel::context::Context::current()
        .map_or_else(|| "Laravel".to_owned(), |_| laravel::config().app.name.clone());
    let minutes = minutes_left(data).to_string();
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut set = |name: &str, value: String| {
        if let Some(entry) = pairs.iter_mut().find(|(key, _)| key == name) {
            entry.1 = value;
        } else {
            pairs.push((name.to_owned(), value));
        }
    };
    for (name, value) in &data.replacements {
        set(name, value.clone());
    }
    set("app", app);
    set("guard", data.guard.clone());
    set("code", data.code.clone().unwrap_or_default());
    set("minutes", minutes.clone());
    if let Some(entry) = pairs.iter_mut().find(|(key, _)| key == "reason")
        && entry.1 == "refresh_token_reuse"
    {
        entry.1 = line("notifications.refresh_token_reuse.reasons.token_reuse", &[]);
    }
    let replace: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();

    let mut content = MailContent {
        subject: line(&format!("{copy}.subject"), &replace),
        intro: Vec::new(),
        action: None,
        outro: Vec::new(),
    };
    content.line(line(&format!("{copy}.intro"), &replace));
    if data.code.is_some() {
        content.line(line("notifications.code_line", &replace));
    }
    if let Some(url) = &data.url {
        content.action = Some(MailAction {
            text: line(&format!("{key}.action"), &replace),
            url: url.clone(),
        });
    }
    if data.expires_at.is_some() {
        let count = minutes.parse::<i64>().unwrap_or(0);
        content.line(translation::choice(
            &format!("{NAMESPACE}::notifications.expiry"),
            count,
            &replace,
        ));
    }
    content.line(line(&format!("{copy}.outro"), &replace));
    content
}

/// The mail of a notification, as the host's mail fake records it.
#[derive(Debug, Clone)]
pub struct AuthenticationMail {
    /// Which notification.
    pub kind: NotificationType,
    /// Its content.
    pub content: MailContent,
}

impl Mailable for AuthenticationMail {
    fn build(&self) -> laravel::Result<Message> {
        Ok(self.content.message())
    }
}
