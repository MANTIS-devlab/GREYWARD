//! Native folder reviews. The webview never supplies a pathname or a descriptor.
use dbus::blocking::Connection;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    sync::Mutex,
    time::{Duration, Instant},
};

const NAME: &str = "systems.mantis.greyward.Folders1";
const PATH: &str = "/systems/mantis/greyward/Folders1";
const OFF: &str = "UNAVAILABLE";

#[derive(Deserialize, Serialize, PartialEq, Eq, Copy, Clone)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum Action {
    Lock,
    Repair,
    Release,
}
impl Action {
    fn method(self) -> &'static str {
        match self {
            Self::Lock => "Lock",
            Self::Repair => "Repair",
            Self::Release => "Release",
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Review {
    schema: String,
    token: String,
    operation: Action,
    folder: String,
    entries: u16,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Status {
    Locked,
    Review,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    id: String,
    folder: String,
    entries: u16,
    state: Status,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema: String,
    folders: Vec<Row>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    state: String,
}

fn valid_key(k: &str) -> bool {
    k.len() == 64
        && k.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
fn valid(folder: &str, n: u16) -> bool {
    (1..=256).contains(&n)
        && folder.len() <= 256
        && (folder == PROTECTED || folder.contains('/'))
        && folder.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && part.trim() == part
                && part
                    .chars()
                    .all(|c| c.is_alphanumeric() || " _-().".contains(c))
        })
}
fn call(member: &str, args: impl dbus::arg::AppendAll, timeout: u64) -> Result<String, String> {
    let bus = Connection::new_address("unix:path=/run/dbus/system_bus_socket").map_err(|_| OFF)?;
    let proxy = bus.with_proxy(NAME, PATH, Duration::from_secs(timeout));
    let (s,): (String,) = proxy.method_call(NAME, member, args).map_err(|_| OFF)?;
    if s.len() > 32768 {
        return Err(OFF.into());
    }
    Ok(s)
}
fn outcome(s: &str) -> String {
    match serde_json::from_str::<Outcome>(s)
        .ok()
        .map(|x| x.state)
        .as_deref()
    {
        Some(
            state @ ("UNSUPPORTED" | "AUTH_UNAVAILABLE" | "CHANGED" | "VERIFIED" | "CANCELLED"),
        ) => state.into(),
        _ => OFF.into(),
    }
}
enum Target {
    Chosen(File),
    Known(String),
}
impl Target {
    fn submit(&self, action: Action, proof: &str) -> Result<String, String> {
        let timeout = if proof.is_empty() { 9 } else { 50 };
        match self {
            Self::Chosen(f) => call(
                action.method(),
                (f.try_clone().map_err(|_| OFF)?, proof),
                timeout,
            ),
            Self::Known(id) => call(action.method(), (id, proof), timeout),
        }
    }
}
struct Pending {
    action: Action,
    target: Target,
    token: String,
    start: Instant,
}
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

const PROTECTED: &str = "Protected Folder";
const PRIVATE: &str = "GREYWARD/Private";

#[derive(Serialize)]
pub(crate) struct Folders {
    rows: Vec<Row>,
    // This is a shortcut, never evidence of a lock.
    private_folder: Option<&'static str>,
}

fn private_dir(home: &std::path::Path, relative: &str) -> Option<File> {
    if !matches!(relative, PRIVATE | PROTECTED) {
        return None;
    }
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    if !home.is_absolute() {
        return None;
    }
    let uid = rustix::process::getuid().as_raw();
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut resolve = ResolveFlags::NO_SYMLINKS;
    let mut dir = openat2(CWD, home, flags, Mode::empty(), resolve).ok()?;
    if rustix::fs::fstat(&dir).ok()?.st_uid != uid {
        return None;
    }
    resolve |= ResolveFlags::BENEATH | ResolveFlags::NO_XDEV;
    for name in relative.split('/') {
        dir = openat2(&dir, name, flags, Mode::empty(), resolve).ok()?;
        let attrs = rustix::fs::fstat(&dir).ok()?;
        if attrs.st_uid != uid || attrs.st_mode & 0o7777 != 0o700 {
            return None;
        }
    }
    Some(dir.into())
}

fn default_target(relative: &str) -> Option<File> {
    private_dir(std::path::Path::new(&std::env::var_os("HOME")?), relative)
}

#[tauri::command]
pub(crate) async fn list_locked_folders() -> Result<Folders, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let s = call("List", (), 9)?;
        let inv: Inventory = serde_json::from_str(&s).map_err(|_| OFF)?;
        if inv.schema != "greyward.folders/v1"
            || inv.folders.len() > 32
            || inv
                .folders
                .iter()
                .any(|r| !valid_key(&r.id) || !valid(&r.folder, r.entries))
        {
            return Err(OFF.into());
        }
        let private_folder = [PROTECTED, PRIVATE].into_iter().find(|candidate| {
            inv.folders.len() < 32
                && !inv.folders.iter().any(|row| {
                    let path = std::path::Path::new(&row.folder);
                    path.starts_with(candidate) || std::path::Path::new(candidate).starts_with(path)
                })
                && default_target(candidate).is_some()
        });
        Ok(Folders {
            rows: inv.folders,
            private_folder,
        })
    })
    .await
    .map_err(|_| OFF)?
}

#[tauri::command]
pub(crate) async fn review_folder(
    action: Action,
    id: Option<String>,
) -> Result<Option<Review>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut slot = PENDING.try_lock().map_err(|_| "BUSY")?;
        *slot = None;
        let shortcut = match (action, id.as_deref()) {
            (Action::Lock, Some("protected")) => Some(PROTECTED),
            (Action::Lock, Some("private")) => Some(PRIVATE),
            _ => None,
        };
        let target = match (action, id) {
            (Action::Lock, Some(_)) => {
                let name = shortcut.ok_or("CHANGED")?;
                Target::Chosen(default_target(name).ok_or("CHANGED")?)
            }
            (Action::Lock, None) => {
                let Some(path) = super::choose_path(
                    true,
                    "Choose a folder to lock",
                    "Choisir un dossier à verrouiller",
                )
                .map_err(|_| OFF)?
                else {
                    return Ok(None);
                };
                use rustix::fs::{Mode, OFlags, open};
                Target::Chosen(
                    open(
                        path,
                        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|_| "UNSUPPORTED")?
                    .into(),
                )
            }
            (Action::Repair | Action::Release, Some(k)) if valid_key(&k) => Target::Known(k),
            _ => return Err("CHANGED".into()),
        };
        let s = target.submit(action, "")?;
        let ticket: Review = serde_json::from_str(&s).map_err(|_| match outcome(&s).as_str() {
            "UNSUPPORTED" => "UNSUPPORTED",
            "CHANGED" => "CHANGED",
            _ => OFF,
        })?;
        if ticket.schema != "greyward.folder-review/v1"
            || ticket.operation != action
            || shortcut.is_some_and(|name| ticket.folder != name)
            || !valid_key(&ticket.token)
            || !valid(&ticket.folder, ticket.entries)
        {
            return Err(OFF.into());
        }
        *slot = Some(Pending {
            action,
            target,
            token: ticket.token.clone(),
            start: Instant::now(),
        });
        Ok(Some(ticket))
    })
    .await
    .map_err(|_| OFF)?
}

#[tauri::command]
pub(crate) async fn finish_folder_review(token: String, approve: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let change = PENDING
            .try_lock()
            .map_err(|_| "BUSY")?
            .take()
            .filter(|p| p.token == token && p.start.elapsed() < Duration::from_secs(60))
            .ok_or("CHANGED")?;
        if !approve {
            return Ok("CANCELLED".into());
        }
        Ok(outcome(&change.target.submit(change.action, &token)?))
    })
    .await
    .map_err(|_| OFF)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, DirBuilder};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};

    #[test]
    fn shortcut_requires_a_real_private_tree_and_holds_the_reviewed_directory() {
        let home = std::env::temp_dir().join(format!("gw-folder-{}", std::process::id()));
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(&home).unwrap();
        assert!(valid(PROTECTED, 1));
        assert!(!valid("Documents", 1));
        assert!(private_dir(&home, "Documents").is_none());
        let direct = home.join(PROTECTED);
        builder.create(&direct).unwrap();
        assert!(private_dir(&home, PROTECTED).is_some());
        fs::remove_dir(&direct).unwrap();
        symlink(&home, &direct).unwrap();
        assert!(private_dir(&home, PROTECTED).is_none());
        let parent = home.join("GREYWARD");
        let target = home.join(PRIVATE);
        assert!(private_dir(&home, PRIVATE).is_none());
        builder.create(&parent).unwrap();
        builder.create(&target).unwrap();
        let held = private_dir(&home, PRIVATE).unwrap();
        let original = held.metadata().unwrap().ino();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_dir(&home, PRIVATE).is_none());
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        fs::rename(&target, home.join("old")).unwrap();
        symlink(home.join("old"), &target).unwrap();
        assert!(private_dir(&home, PRIVATE).is_none());
        fs::remove_file(&target).unwrap();
        builder.create(&target).unwrap();
        assert_ne!(
            private_dir(&home, PRIVATE)
                .unwrap()
                .metadata()
                .unwrap()
                .ino(),
            original
        );
        assert_eq!(held.metadata().unwrap().ino(), original);
        fs::rename(&parent, home.join("moved")).unwrap();
        symlink(home.join("moved"), &parent).unwrap();
        assert!(private_dir(&home, PRIVATE).is_none());
        fs::remove_dir_all(home).unwrap();
    }
}
