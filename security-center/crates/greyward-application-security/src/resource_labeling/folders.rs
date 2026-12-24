//! Offline-installed `SELinux` type for locked document trees. There is no policy
//! compiler, user-controlled label, file reader or discretionary allow operation.
//! Releasing always takes a fresh owner decision, including after interruption.
use super::{
    FilesystemIdentity, HeldObject, ObjectStamp, RESOLVE, ResourceRegistrationError as Error,
    check, context,
};
use crate::{
    DirectorySelection, LocalAccount, content_generation,
    selinux_readback::{SEALED_TYPE, sealed_boundary},
};
use rusqlite::{Connection, TransactionBehavior, params};
use rustix::fs::{Mode, OFlags, XattrFlags, openat2};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_FOLDERS: usize = 32;
const MAX_ENTRIES: usize = 256;
const STORE: &str = "/var/lib/greyward-locked-folders";
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Member {
    name: PathBuf,
    inode: u64,
    directory: bool,
    original: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Seal {
    uid: u32,
    account: String,
    folder: String,
    fs: FilesystemIdentity,
    members: Vec<Member>,
}

fn stamp_id(data: &impl Serialize) -> Result<String> {
    Ok(
        content_generation(&serde_json::to_vec(data).map_err(|_| Error::Changed)?)
            .as_str()
            .to_owned(),
    )
}
// A login shell or GECOS update must not orphan locked objects. Bind
// enrollment to the actual home directory and account, and still recheck
// the full account generation across every interactive operation.
fn owner_key(account: &LocalAccount) -> Result<String> {
    let home = fs::symlink_metadata(&account.home)?;
    if !home.is_dir() || home.uid() != account.uid {
        return Err(Error::Changed);
    }
    stamp_id(&(
        &account.name,
        account.uid,
        account.gid,
        &account.home,
        home.ino(),
    ))
}
fn visible_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && path.split('/').all(|part| {
            !part.is_empty()
                && part.trim() == part
                && !part.starts_with('.')
                && part
                    .chars()
                    .all(|c| c.is_alphanumeric() || " _-().".contains(c))
        })
}
fn normal(label: &str) -> bool {
    matches!(
        label.split_once(':'),
        Some((
            "unconfined_u" | "system_u" | "greyward_guard_u" | "user_u",
            "object_r:user_home_t:s0"
        ))
    )
}
fn sealed() -> String {
    format!("system_u:object_r:{SEALED_TYPE}:s0")
}
fn open_dir(base: &File, relative: &Path) -> Result<File> {
    Ok(File::from(openat2(
        base,
        relative,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        RESOLVE,
    )?))
}
fn supported_root(relative: &str) -> bool {
    visible_path(relative) && (relative == "Protected Folder" || relative.contains('/'))
}

fn root(account: &LocalAccount, relative: &str) -> Result<File> {
    if !supported_root(relative) {
        return Err(Error::UnsupportedTree);
    }
    let base = rustix::fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let home = File::from(openat2(
        base,
        account.home.trim_start_matches('/'),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_SYMLINKS,
    )?);
    if home.metadata()?.uid() != account.uid {
        return Err(Error::Changed);
    }
    open_dir(&home, Path::new(relative))
}

fn tree(
    account: &LocalAccount,
    folder: &str,
    deadline: Instant,
) -> Result<(FilesystemIdentity, Vec<HeldObject>)> {
    let dir = root(account, folder)?;
    let identity = FilesystemIdentity::read(&dir)?;
    if ![0x9123_683e, 0x0000_ef53, 0x5846_5342].contains(&identity.kind) {
        return Err(Error::UnsupportedTree);
    }
    let mut objects = super::collect_bounded(dir, account.uid, deadline, MAX_ENTRIES)?;
    if objects.len() > MAX_ENTRIES {
        return Err(Error::UnsupportedTree);
    }
    objects.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok((identity, objects))
}
impl Seal {
    fn capture(
        account: &LocalAccount,
        selected: &DirectorySelection,
        deadline: Instant,
    ) -> Result<Self> {
        let path = fs::read_link(selected.held_metadata_path()?)?;
        let relative = path
            .strip_prefix(&account.home)
            .ok()
            .and_then(Path::to_str)
            .ok_or(Error::UnsupportedTree)?;
        let (fs, objects) = tree(account, relative, deadline)?;
        let receipt = selected.object_receipt()?;
        let first = objects.first().ok_or(Error::Changed)?;
        if (receipt.device, receipt.inode) != (first.stamp.device, first.stamp.inode) {
            return Err(Error::Changed);
        }
        let mut members = Vec::with_capacity(objects.len());
        for obj in objects {
            if !normal(&obj.original) || obj.relative.to_str().is_none_or(|s| s.len() > 1024) {
                return Err(Error::UnsupportedTree);
            }
            members.push(Member {
                name: obj.relative,
                inode: obj.stamp.inode,
                directory: obj.file.metadata()?.is_dir(),
                original: obj.original,
            });
        }
        Ok(Self {
            account: owner_key(account)?,
            uid: account.uid,
            folder: relative.to_owned(),
            fs,
            members,
        })
    }
    fn reopen(&self, account: &LocalAccount, deadline: Instant) -> Result<Vec<HeldObject>> {
        if self.account != owner_key(account)? || self.uid != account.uid {
            return Err(Error::Changed);
        }
        let (fs, objects) = tree(account, &self.folder, deadline)?;
        if fs != self.fs || objects.len() != self.members.len() {
            return Err(Error::Changed);
        }
        let locked = sealed();
        for (m, o) in self.members.iter().zip(&objects) {
            if m.name != o.relative
                || m.inode != o.stamp.inode
                || m.directory != o.file.metadata()?.is_dir()
                || !normal(&m.original)
                || (o.original != m.original && o.original != locked)
            {
                return Err(Error::Changed);
            }
            o.unchanged()?;
        }
        Ok(objects)
    }
}

// Store only metadata in a root-private SQLite transaction. Each transition
// is durable before relabeling. A crash is a review, never a release trigger.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Phase {
    Locking,
    Locked,
    Releasing,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    tree: Seal,
    phase: Phase,
    revision: u64,
}

struct Ledger(Connection);
fn storage(error: rusqlite::Error) -> Error {
    Error::Storage(crate::StoreError::Database(error))
}
impl Ledger {
    fn open() -> Result<Self> {
        let dir = Path::new(STORE);
        for p in dir.ancestors() {
            let m = fs::symlink_metadata(p)?;
            if !m.is_dir()
                || m.uid() != 0
                || m.mode() & 0o022 != 0
                || (p == dir && m.mode() & 0o077 != 0)
            {
                return Err(Error::Changed);
            }
        }
        let path = dir.join("ledger.sqlite");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
                return Err(Error::Changed);
            }
        }
        Self::setup(
            Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )
            .map_err(storage)?,
        )
    }
    fn setup(db: Connection) -> Result<Self> {
        db.busy_timeout(Duration::from_millis(100))
            .map_err(storage)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA;
CREATE TABLE IF NOT EXISTS locked_v1 (uid INTEGER NOT NULL, id TEXT NOT NULL, record TEXT NOT NULL CHECK(length(CAST(record AS BLOB))<=524288),PRIMARY KEY(uid,id));").map_err(storage)?;
        Ok(Self(db))
    }
    fn list(&self, owner: &LocalAccount) -> Result<Vec<(String, Entry)>> {
        let mut stmt = self
            .0
            .prepare("SELECT id,record FROM locked_v1 WHERE uid=?1 ORDER BY id LIMIT ?2")
            .map_err(storage)?;
        let rows = stmt
            .query_map(params![owner.uid, MAX_FOLDERS + 1], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(storage)?;
        let mut result = Vec::new();
        for row in rows {
            let (id, encoded) = row.map_err(storage)?;
            let entry: Entry = serde_json::from_str(&encoded).map_err(|_| Error::Changed)?;
            if result.len() >= MAX_FOLDERS
                || entry.tree.uid != owner.uid
                || entry.tree.account != owner_key(owner)?
                || entry.tree.members.is_empty()
                || entry.tree.members.len() > MAX_ENTRIES
                || !visible_path(&entry.tree.folder)
                || id != stamp_id(&entry.tree)?
                || entry.revision == 0
            {
                return Err(Error::Changed);
            }
            result.push((id, entry));
        }
        Ok(result)
    }
    fn change(&mut self, old: Option<&Entry>, new: Option<&Entry>) -> Result<()> {
        match (old.map(|e| e.phase), new.map(|e| e.phase)) {
            (None, Some(Phase::Locking))
            | (Some(_), Some(Phase::Locking | Phase::Releasing))
            | (Some(Phase::Locking), Some(Phase::Locked))
            | (Some(Phase::Releasing), None) => {}
            _ => return Err(Error::Changed),
        }
        let first = old.or(new).ok_or(Error::Changed)?;
        let uid = first.tree.uid;
        let id = stamp_id(&first.tree)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if let Some(old) = old {
            let prev = serde_json::to_string(old).map_err(|_| Error::Changed)?;
            if tx
                .execute(
                    "DELETE FROM locked_v1 WHERE uid=?1 AND id=?2 AND record=?3",
                    params![uid, id, prev],
                )
                .map_err(storage)?
                != 1
            {
                return Err(Error::Changed);
            }
        } else {
            let count: usize = tx
                .query_row(
                    "SELECT count(*) FROM locked_v1 WHERE uid=?1",
                    [uid],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if count >= MAX_FOLDERS {
                return Err(Error::UnsupportedTree);
            }
        }
        if let Some(next) = new {
            if next.tree != first.tree
                || next.revision
                    != old
                        .map_or(Some(1), |e| e.revision.checked_add(1))
                        .ok_or(Error::Changed)?
            {
                return Err(Error::Changed);
            }
            let encoded = serde_json::to_string(next).map_err(|_| Error::Changed)?;
            tx.execute(
                "INSERT INTO locked_v1 VALUES (?1,?2,?3)",
                params![uid, id, encoded],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(())
    }
}

// Bind the review to the actual volatile stamps too. Replacing a file or
// changing a directory during the protected prompt invalidates the decision.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Action {
    Lock,
    Repair,
    Release,
}

struct Change {
    action: Action,
    previous: Option<Entry>,
    pending: Entry,
    objects: Vec<HeldObject>,
    generation: u32,
}

impl Change {
    fn prepare(
        owner: &LocalAccount,
        action: Action,
        tree: Seal,
        previous: Option<Entry>,
        deadline: Instant,
    ) -> Result<Self> {
        let generation = sealed_boundary(deadline)?;
        let objects = tree.reopen(owner, deadline)?;
        if previous.as_ref().is_some_and(|p| p.tree != tree)
            || previous.is_none() != (action == Action::Lock)
            || (action == Action::Lock && objects.iter().any(|o| !normal(&o.original)))
        {
            return Err(Error::Changed);
        }
        let pending = Entry {
            tree,
            revision: previous
                .as_ref()
                .map_or(Some(1), |e| e.revision.checked_add(1))
                .ok_or(Error::Changed)?,
            phase: if action == Action::Release {
                Phase::Releasing
            } else {
                Phase::Locking
            },
        };
        Ok(Self {
            action,
            previous,
            pending,
            objects,
            generation,
        })
    }
    fn token(&self) -> Result<String> {
        stamp_id(&(
            self.action,
            &self.pending,
            self.generation,
            self.objects
                .iter()
                .map(|o| (&o.stamp, &o.original))
                .collect::<Vec<_>>(),
        ))
    }
    fn apply(self, owner: &LocalAccount, db: &mut Ledger, deadline: Instant) -> Result<()> {
        owner.revalidate_local().map_err(|_| Error::Changed)?;
        if sealed_boundary(deadline)? != self.generation {
            return Err(Error::Changed);
        }
        for obj in &self.objects {
            obj.unchanged()?;
        }
        db.change(self.previous.as_ref(), Some(&self.pending))?;
        let tree = &self.pending.tree;
        let release = self.action == Action::Release;
        let locked = sealed();
        let top = self.objects.first().ok_or(Error::Changed)?;
        // Descriptor for syncing the same filesystem across label changes.
        let sync = File::open(top.proxy())?;
        let count = self.objects.len();
        for j in 0..count {
            check(deadline)?;
            // Lock the root first. Release it last, after all descendants.
            let i = if release { count - 1 - j } else { j };
            let target = if release {
                &tree.members[i].original
            } else {
                &locked
            };
            let obj = &self.objects[i];
            obj.unchanged()?;
            let held_root = root(owner, &tree.folder)?;
            let held = if obj.relative.as_os_str().is_empty() {
                held_root
            } else {
                File::from(openat2(
                    held_root,
                    &obj.relative,
                    OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                    RESOLVE,
                )?)
            };
            if ObjectStamp::from(held.metadata()?) != obj.stamp
                || context(&obj.proxy())? != obj.original
            {
                return Err(Error::Changed);
            }
            if &obj.original != target {
                rustix::fs::setxattr(
                    obj.proxy(),
                    "security.selinux",
                    target.as_bytes(),
                    XattrFlags::REPLACE,
                )?;
                if context(&obj.proxy())? != *target {
                    return Err(Error::Changed);
                }
            }
        }
        rustix::fs::syncfs(&sync)?;
        let current = tree.reopen(owner, deadline)?;
        if current
            .iter()
            .zip(&tree.members)
            .any(|(o, m)| o.original != *if release { &m.original } else { &locked })
            || sealed_boundary(deadline)? != self.generation
        {
            return Err(Error::Changed);
        }
        if release {
            db.change(Some(&self.pending), None)
        } else {
            let complete = Entry {
                tree: self.pending.tree.clone(),
                phase: Phase::Locked,
                revision: self.pending.revision.checked_add(1).ok_or(Error::Changed)?,
            };
            db.change(Some(&self.pending), Some(&complete))
        }
    }
}

use crate::{SystemAuthorizer, SystemPeerResolver};
use dbus::{
    Message,
    arg::prop_cast,
    channel::{MatchingReceiver, Sender},
    strings::BusName,
};
use serde_json::{Value, json};
use std::collections::HashMap;

const BUS: &str = "systems.mantis.greyward.Folders1";
const PATH: &str = "/systems/mantis/greyward/Folders1";
fn caller(resolver: &SystemPeerResolver, sender: &BusName<'_>) -> Result<LocalAccount> {
    if !sender.starts_with(':') {
        return Err(Error::Changed);
    }
    let credentials = resolver
        .credentials(sender, Instant::now() + Duration::from_secs(2))
        .map_err(|_| Error::Changed)?;
    let uid = *prop_cast::<u32>(&credentials, "UnixUserID").ok_or(Error::Changed)?;
    let label = prop_cast::<Vec<u8>>(&credentials, "LinuxSecurityLabel").ok_or(Error::Changed)?;
    if label.strip_suffix(&[0]).unwrap_or(label)
        != b"greyward_guard_u:greyward_guard_r:greyward_guard_t:s0"
    {
        return Err(Error::Changed);
    }
    let passwd = fs::read_to_string("/etc/passwd")?;
    let account = passwd
        .lines()
        .filter_map(|line| LocalAccount::from_passwd(line).ok())
        .find(|a| a.uid == uid)
        .ok_or(Error::Changed)?;
    account.revalidate_local().map_err(|_| Error::Changed)?;
    Ok(account)
}

fn list(db: &Ledger, owner: &LocalAccount, deadline: Instant) -> Result<Value> {
    let generation = sealed_boundary(deadline)?;
    let mut rows = Vec::new();
    for (id, entry) in db.list(owner)? {
        let tree = &entry.tree;
        let locked = entry.phase == Phase::Locked
            && tree
                .reopen(owner, deadline)
                .is_ok_and(|items| items.iter().all(|obj| obj.original == sealed()));
        rows.push(
            json!({"id":id,"folder":tree.folder,"entries":tree.members.len(),
            "state":if locked{"LOCKED"}else{"REVIEW"}}),
        );
    }
    if sealed_boundary(deadline)? != generation {
        return Err(Error::Changed);
    }
    Ok(json!({"schema":"greyward.folders/v1","folders":rows}))
}

fn plan(
    db: &Ledger,
    owner: &LocalAccount,
    msg: &Message,
    member: &str,
    deadline: Instant,
) -> Result<(Change, String)> {
    let rows = db.list(owner)?;
    match member {
        "Lock" => {
            let (fd, proof): (File, String) = msg.read2().map_err(|_| Error::Changed)?;
            let selection = DirectorySelection::capture(fd.into(), owner.uid, deadline)?;
            let tree = Seal::capture(owner, &selection, deadline)?;
            if rows.len() >= MAX_FOLDERS
                || rows.iter().any(|(_, other)| {
                    let a = Path::new(&tree.folder);
                    let b = Path::new(&other.tree.folder);
                    a.starts_with(b) || b.starts_with(a)
                })
            {
                return Err(Error::UnsupportedTree);
            }
            Ok((
                Change::prepare(owner, Action::Lock, tree, None, deadline)?,
                proof,
            ))
        }
        "Repair" | "Release" => {
            let (id, proof): (String, String) = msg.read2().map_err(|_| Error::Changed)?;
            let entry = rows
                .into_iter()
                .find(|row| row.0 == id)
                .ok_or(Error::Changed)?
                .1;
            let action = if member == "Repair" {
                Action::Repair
            } else {
                Action::Release
            };
            Ok((
                Change::prepare(owner, action, entry.tree.clone(), Some(entry), deadline)?,
                proof,
            ))
        }
        _ => Err(Error::Changed),
    }
}

fn handle(
    db: &mut Ledger,
    resolver: &SystemPeerResolver,
    auth: &SystemAuthorizer,
    sender: &BusName<'_>,
    msg: &Message,
) -> Result<Value> {
    let owner = caller(resolver, sender)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let member = msg.member().ok_or(Error::Changed)?;
    let member: &str = &member;
    if msg.path().as_deref() != Some(PATH)
        || msg.interface().as_deref() != Some(BUS)
        || msg.get_no_reply()
    {
        return Err(Error::Changed);
    }
    if member == "List" {
        return list(db, &owner, deadline);
    }
    let (change, proof) = plan(db, &owner, msg, member, deadline)?;
    let token = change.token()?;
    let folder = &change.pending.tree.folder;
    if proof.is_empty() {
        return Ok(
            json!({"schema":"greyward.folder-review/v1","token":token,"folder":folder,
            "entries":change.objects.len(),"operation":change.action}),
        );
    }
    if token != proof {
        return Err(Error::Changed);
    }
    let (action, prompt) = match change.action {
        Action::Release => ("systems.mantis.greyward.folders.release", "Unlock"),
        Action::Lock | Action::Repair => ("systems.mantis.greyward.folders.lock", "Lock"),
    };
    let details = HashMap::from([
        ("greyward.operation".into(), token.clone()),
        (
            "polkit.message".into(),
            format!("{prompt} ~/{folder}  ({} items)", change.objects.len()),
        ),
    ]);
    if let Err(e) = auth.check_fresh(
        sender,
        action,
        details,
        &token,
        Duration::from_secs(30),
        true,
    ) {
        return Ok(json!({"state":match e{
            crate::AuthorizationError::NotAuthorized|crate::AuthorizationError::AuthenticationRequired=>"CANCELLED",
            _=>"AUTH_UNAVAILABLE"
        }}));
    }
    if caller(resolver, sender)? != owner {
        return Err(Error::Changed);
    }
    change.apply(&owner, db, Instant::now() + Duration::from_secs(8))?;
    Ok(json!({"state":"VERIFIED"}))
}

// Leave the 5 min systemd backstop in place. A last request can arrive
// after a full idle wait, then spend 2 + 5 + 30 + 2 + 8 seconds in owner
// lookup, planning, authorization, revalidation and application. Retire
// between replies only. A preview is already revalidated from the ledger
// on submission, even when the bus reactivates a different process.
const IDLE_WAIT: Duration = Duration::from_secs(30);
const ACCEPT_WINDOW: Duration = Duration::from_secs(210);

fn serve_queue(
    connection: &dbus::blocking::Connection,
    accept_until: Instant,
) -> std::result::Result<(), dbus::Error> {
    while Instant::now() < accept_until && connection.process(IDLE_WAIT)? {}
    // send() only queues the reply. A busy client must receive the final
    // result before the process drops its bus connection.
    connection.channel().flush();
    Ok(())
}

/// Serve one serialized, on-demand owner queue. There is no daemon watching
/// the home directory and no automatic completion of interrupted releases.
/// # Errors
/// Missing policy, storage, dedicated domain or system bus refuses activation.
pub fn serve() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    if rustix::process::geteuid().as_raw() != 0
        || fs::read_to_string("/proc/self/attr/current")?.trim_end_matches(['\0', '\n'])
            != "system_u:system_r:greyward_folders_t:s0"
    {
        return Err("Missing folder confinement".into());
    }
    let connection = crate::peer_bus::system_connection()?;
    let resolver = SystemPeerResolver::connect()?;
    let auth = SystemAuthorizer::connect()?;
    let mut db = Ledger::open()?;
    if connection.request_name(BUS, false, false, true)?
        != dbus::blocking::stdintf::org_freedesktop_dbus::RequestNameReply::PrimaryOwner
    {
        return Err("Unavailable folder name".into());
    }
    let mut admission = crate::broker::Admission::new();
    connection.start_receive(
        dbus::message::MatchRule::new_method_call(),
        Box::new(move |msg, transport| {
            let outcome = msg
                .sender()
                .filter(|s| admission.accept(s, Instant::now()))
                .ok_or(Error::Changed)
                .and_then(|sender| handle(&mut db, &resolver, &auth, &sender, &msg));
            let payload = match outcome {
                Ok(data) => data,
                Err(Error::UnsupportedTree) => json!({"state":"UNSUPPORTED"}),
                Err(Error::Changed) => json!({"state":"CHANGED"}),
                Err(_) => json!({"state":"UNAVAILABLE"}),
            };
            let _ = transport.send(msg.return_with_args((payload.to_string(),)));
            true
        }),
    );
    serve_queue(&connection, started + ACCEPT_WINDOW)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "run under dbus-run-session with a private test bus"]
    fn last_request_gets_its_reply_before_retirement() {
        let connection = dbus::blocking::Connection::new_session().unwrap();
        let name = connection.unique_name().to_string();
        let (ready, wait) = std::sync::mpsc::channel();
        connection.start_receive(
            dbus::message::MatchRule::new_method_call(),
            Box::new(move |msg, transport| {
                // Simulate an operation crossing the retirement boundary.
                std::thread::sleep(Duration::from_millis(350));
                transport.send(msg.return_with_args((37u32,))).unwrap();
                true
            }),
        );
        let client = std::thread::spawn(move || {
            let client = dbus::blocking::Connection::new_session().unwrap();
            let proxy = client.with_proxy(name, PATH, Duration::from_secs(3));
            ready.send(()).unwrap();
            let reply: (u32,) = proxy.method_call(BUS, "List", ()).unwrap();
            assert_eq!(reply, (37,));
        });
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
        let start = Instant::now();
        serve_queue(&connection, start + Duration::from_millis(250)).unwrap();
        drop(connection);
        client.join().unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    fn entry(phase: Phase, revision: u64) -> Entry {
        Entry {
            phase,
            revision,
            tree: Seal {
                uid: 1000,
                account: "fixture".into(),
                folder: "Documents/Review".into(),
                fs: FilesystemIdentity {
                    kind: 0xEF53,
                    id: "fixture".into(),
                },
                members: vec![Member {
                    name: PathBuf::new(),
                    inode: 7,
                    directory: true,
                    original: "system_u:object_r:user_home_t:s0".into(),
                }],
            },
        }
    }
    #[test]
    fn pending_record_survives_reopen_and_never_completes_release_by_itself() {
        let dir = std::env::temp_dir().join(format!("greyward-folder-test-{}", std::process::id()));
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
            .create(&dir)
            .unwrap();
        let path = dir.join("ledger.sqlite");
        let open = || Ledger::setup(Connection::open(&path).unwrap()).unwrap();
        let mut db = open();
        let first = entry(Phase::Locking, 1);
        let done = entry(Phase::Locked, 2);
        let release = entry(Phase::Releasing, 3);
        assert!(db.change(None, Some(&done)).is_err());
        db.change(None, Some(&first)).unwrap();
        drop(db);
        let mut db = open();
        assert!(db.change(Some(&first), None).is_err());
        assert!(db.change(Some(&first), Some(&release)).is_err());
        db.change(Some(&first), Some(&done)).unwrap();
        assert!(db.change(Some(&first), Some(&done)).is_err());
        db.change(Some(&done), Some(&release)).unwrap();
        drop(db);
        let mut db = open();
        assert!(db.change(Some(&done), None).is_err());
        db.change(Some(&release), None).unwrap();
        assert!(db.change(Some(&release), None).is_err());
        drop(db);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn protect_only_unambiguous_names_and_normal_labels() {
        assert!(supported_root("Protected Folder"));
        assert!(supported_root("Documents/Données personnelles"));
        assert!(supported_root("GREYWARD/Private"));
        for invalid in [
            "Documents",
            "Desktop",
            ".config",
            "Protected Folder ",
            "../Private",
        ] {
            assert!(!supported_root(invalid));
        }
        for unsafe_path in [
            "../folder",
            "a/../b",
            "x//y",
            "/absolute",
            "a/ leading",
            "a/.ssh",
            "a/\u{202e}exe",
            "a/\n",
        ] {
            assert!(!visible_path(unsafe_path));
        }
        assert!(visible_path("Documents/Privé 1"));
        assert!(!normal(&sealed()));
        assert!(!normal("system_u:object_r:admin_home_t:s0"));
    }
}
