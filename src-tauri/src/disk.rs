use std::{
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW},
    UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR},
};

const DRIVE_FIXED: u32 = 3;
const COMFORTABLE: u64 = 20 * 1024 * 1024 * 1024;

fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// Free bytes on the volume of `path`, or of its closest existing parent.
pub fn free_space(path: &Path) -> Option<u64> {
    let dir = path.ancestors().find(|p| p.exists())?;
    let mut free = 0u64;
    // SAFETY: the path is NUL-terminated and `free` outlives the call; the other outputs are optional.
    let ok = unsafe { GetDiskFreeSpaceExW(wide(dir).as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
    (ok != 0).then_some(free)
}

/// Documents, unless that disk is almost full and another internal disk has more room.
pub fn default_backup_dir(documents: &Path) -> PathBuf {
    let here = free_space(documents).unwrap_or(0);
    if here < COMFORTABLE {
        let best = ('C'..='Z')
            .map(|l| PathBuf::from(format!("{l}:\\")))
            // SAFETY: the path is NUL-terminated.
            .filter(|p| unsafe { GetDriveTypeW(wide(p).as_ptr()) } == DRIVE_FIXED)
            .filter_map(|p| Some((free_space(&p)?, p)))
            .max();
        if let Some((free, disk)) = best {
            if free > here && !documents.starts_with(&disk) {
                return disk.join("ServerSave");
            }
        }
    }
    documents.join("ServerSave")
}

pub fn fatal(message: &str) {
    // SAFETY: both strings are NUL-terminated and live until the call returns.
    unsafe { MessageBoxW(std::ptr::null_mut(), wide(message).as_ptr(), wide("ServerSave").as_ptr(), MB_ICONERROR) };
}
