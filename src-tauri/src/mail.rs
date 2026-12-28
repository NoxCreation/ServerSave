//! Mail accounts. Passwords only come in, and the assistant has no way to these commands.
use serversave_core::{
    engine::Engine,
    error::{AppError, Code, Result},
    mail::{
        billionmail::{self, BillionMail},
        Account, Draft, Folder, Mail, Mark, Message, Page, Place, Search,
    },
};
use std::{path::PathBuf, sync::Arc};
use tauri::{AppHandle, State, Url};
use tauri_plugin_opener::OpenerExt;

type Post<'a> = State<'a, Mail>;

/// Checks the account and saves it. `password`: `None` uses the stored one.
#[tauri::command]
pub async fn mail_save(mail: Post<'_>, account: Account, password: Option<String>) -> Result<()> {
    mail.save(account, password).await
}

#[tauri::command]
pub fn mail_remove(mail: Post, id: String) -> Result<()> {
    mail.remove(&id)
}

#[tauri::command]
pub async fn mail_folders(mail: Post<'_>, id: String) -> Result<Vec<Folder>> {
    mail.folders(&id).await
}

#[tauri::command]
pub async fn mail_messages(mail: Post<'_>, id: String, folder: String, search: Search, skip: usize) -> Result<Page> {
    mail.messages(&id, &folder, &search, skip).await
}

#[tauri::command]
pub async fn mail_message(mail: Post<'_>, id: String, at: Place, uid: u32, pictures: bool) -> Result<Message> {
    mail.message(&id, &at, uid, pictures).await
}

#[tauri::command]
pub async fn mail_attachment(
    mail: Post<'_>,
    id: String,
    at: Place,
    uid: u32,
    index: usize,
    into: PathBuf,
) -> Result<()> {
    mail.save_attachment(&id, &at, uid, index, &into).await
}

#[tauri::command]
pub async fn mail_mark(mail: Post<'_>, id: String, at: Place, uids: Vec<u32>, mark: Mark, on: bool) -> Result<()> {
    mail.mark(&id, &at, &uids, mark, on).await
}

#[tauri::command]
pub async fn mail_move(mail: Post<'_>, id: String, at: Place, uids: Vec<u32>, to: String) -> Result<()> {
    mail.relocate(&id, &at, &uids, &to).await
}

#[tauri::command]
pub async fn mail_delete(mail: Post<'_>, id: String, at: Place, uids: Vec<u32>, forever: bool) -> Result<()> {
    mail.delete(&id, &at, &uids, forever).await
}

/// The answer is what failed once the message was already sent.
#[tauri::command]
pub async fn mail_send(mail: Post<'_>, id: String, draft: Draft) -> Result<Option<AppError>> {
    mail.send(&id, draft).await
}

#[tauri::command]
pub async fn billionmail_find(engine: State<'_, Arc<Engine>>, server_id: String) -> Result<Option<BillionMail>> {
    billionmail::find(&*engine.ssh(&server_id).await?).await
}

/// Opens a link of a message or a repository in the browser. Anything else could start a program.
#[tauri::command]
pub fn open_link(app: AppHandle, url: String) -> Result<()> {
    if !Url::parse(&url).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) {
        return Err(AppError::new(Code::Invalid, "This link cannot be opened"));
    }
    app.opener().open_url(url, None::<&str>).map_err(|e| AppError::new(Code::Invalid, e.to_string()))
}
