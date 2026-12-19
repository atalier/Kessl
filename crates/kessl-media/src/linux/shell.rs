//! Desktop dialogs on Linux, through the tools desktops ship: zenity (GNOME and most others),
//! else kdialog (KDE).

use anyhow::{Result, bail};
use std::path::PathBuf;
use std::process::Command;

/// Lets the user pick files (several at once). Empty: cancelled. `owner` is unused here (a
/// window handle on Windows).
pub fn pick_files(title: &str, _owner: Option<isize>) -> Result<Vec<PathBuf>> {
    let attempts: [(&str, Vec<&str>); 2] = [
        ("zenity", vec!["--file-selection", "--multiple", "--separator=\n", "--title", title]),
        ("kdialog", vec!["--getopenfilename", ".", "--multiple", "--separate-output", "--title", title]),
    ];
    for (program, args) in attempts {
        let output = match Command::new(program).args(&args).output() {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => bail!("{program}: {e}"),
        };
        // exit status 1: cancelled
        if !output.status.success() {
            return Ok(Vec::new());
        }
        return Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(PathBuf::from)
            .collect());
    }
    bail!("no file dialog on this desktop: install zenity or kdialog")
}
