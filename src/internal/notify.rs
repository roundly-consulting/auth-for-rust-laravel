//! Notification delivery (PHP `NotificationDispatcher`): the mail is rendered in the recipient's
//! locale, then sent now, in the background after the response, or from the queue (encrypted, as
//! every queued mail is).

use package_toolkit_for_rust_laravel::locale;

use crate::account::AuthAccount;
use crate::data::NotificationData;
use crate::enums::{NotificationDelivery, NotificationType};
use crate::error::Result;
use crate::guard::GuardConfig;
use crate::support::mail::render;

/// Mails `kind` to the account's address, in its preferred locale.
pub(crate) async fn send(
    guard: &GuardConfig,
    kind: NotificationType,
    account: &dyn AuthAccount,
    data: NotificationData,
) -> Result<()> {
    let Some(email) = account.email().filter(|email| !email.is_empty()) else {
        return Ok(());
    };
    send_to(guard, kind, &email, data, account.locale().as_deref()).await
}

/// Mails `kind` to `email`, in `locale` when given.
pub(crate) async fn send_to(
    guard: &GuardConfig,
    kind: NotificationType,
    email: &str,
    data: NotificationData,
    locale: Option<&str>,
) -> Result<()> {
    let Some(notification) = guard.notification(kind) else {
        return Ok(());
    };
    let content = match locale.filter(|locale| locale::is_valid(locale)) {
        Some(locale) => locale::using(locale, || render(kind, &data)),
        None => render(kind, &data),
    };
    let mail = notification.mail(kind, content);
    let settings = &guard.settings().notifications;
    match settings.delivery {
        NotificationDelivery::Sync => {
            laravel::mail::to(email).send(mail).await?;
        }
        // A queue worker has no response to wait for (PHP sends `after_response` mail sync inside
        // `queue:work`): send inline, so a transport failure fails the job and it retries.
        NotificationDelivery::AfterResponse if in_worker() => {
            laravel::mail::to(email).send(mail).await?;
        }
        NotificationDelivery::AfterResponse => laravel::mail::to(email).send_background(mail)?,
        NotificationDelivery::Queue => {
            let mut pending = laravel::mail::to(email).queue(mail);
            if let Some(connection) = &settings.connection {
                pending = pending.on_connection(connection.clone());
            }
            if let Some(queue) = &settings.queue {
                pending = pending.on_queue(queue.clone());
            }
            pending.await?;
        }
    }
    Ok(())
}

fn in_worker() -> bool {
    laravel::foundation::host().is_some_and(|host| host.is_worker())
}
