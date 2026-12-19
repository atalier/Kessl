//! Windows shell dialogs.

use anyhow::{Context, Result};
use std::path::PathBuf;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize};
use windows::Win32::UI::Shell::{
    FOS_ALLOWMULTISELECT, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH,
};
use windows::core::HSTRING;

/// Lets the user pick files (several at once) in the standard dialog, on a thread of its own
/// (COM apartment). Empty: cancelled. `owner`: the window it belongs to, if any.
pub fn pick_files(title: &str, owner: Option<isize>) -> Result<Vec<PathBuf>> {
    let title = title.to_string();
    std::thread::spawn(move || unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().context("COM")?;
        let res = (|| -> Result<Vec<PathBuf>> {
            let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetOptions(dialog.GetOptions()? | FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM)?;
            dialog.SetTitle(&HSTRING::from(title.as_str()))?;
            let hwnd = owner.map(|h| HWND(h as *mut _));
            if dialog.Show(hwnd).is_err() {
                return Ok(Vec::new()); // cancelled
            }
            let items = dialog.GetResults()?;
            let mut paths = Vec::new();
            for i in 0..items.GetCount()? {
                let name = items.GetItemAt(i)?.GetDisplayName(SIGDN_FILESYSPATH)?;
                paths.push(PathBuf::from(name.to_string()?));
                CoTaskMemFree(Some(name.0 as *const _));
            }
            Ok(paths)
        })();
        CoUninitialize();
        res
    })
    .join()
    .map_err(|_| anyhow::anyhow!("the file dialog crashed"))?
}
