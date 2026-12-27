//! Native file dialogs and validation shared by OpenConnect and sing-box.
#[cfg(windows)]
mod platform {
    use std::{
        ffi::OsString,
        fs,
        os::windows::{
            ffi::{OsStrExt, OsStringExt},
            fs::MetadataExt,
        },
        path::{Component, Path, PathBuf, Prefix},
    };
    use tauri::{AppHandle, Manager};
    use windows_sys::Win32::{
        Storage::FileSystem::{GetDriveTypeW, FILE_ATTRIBUTE_REPARSE_POINT},
        UI::Controls::Dialogs::{
            CommDlgExtendedError, GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER,
            OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_NODEREFERENCELINKS, OFN_PATHMUSTEXIST,
            OPENFILENAMEW,
        },
    };
    const PATH_CAPACITY: usize = 32_768;
    const LOCAL_ERROR: &str = "仅支持本地磁盘文件，不支持网络路径或链接";
    const FILE_ERROR: &str = "本地文件不存在或无法访问";

    pub(crate) fn choose_file(
        app: &AppHandle,
        title: &str,
        filter: &str,
    ) -> Result<Option<PathBuf>, &'static str> {
        let window = app
            .get_webview_window("main")
            .ok_or("无法打开文件选择窗口")?;
        let owner = window.hwnd().map_err(|_| "无法打开文件选择窗口")?;
        let title: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
        let filter: Vec<u16> = filter.encode_utf16().collect();
        let mut selected = vec![0u16; PATH_CAPACITY];
        let mut options = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner.0,
            lpstrTitle: title.as_ptr(),
            lpstrFilter: filter.as_ptr(),
            nFilterIndex: 1,
            lpstrFile: selected.as_mut_ptr(),
            nMaxFile: selected.len() as u32,
            Flags: OFN_EXPLORER
                | OFN_FILEMUSTEXIST
                | OFN_PATHMUSTEXIST
                | OFN_NOCHANGEDIR
                | OFN_DONTADDTORECENT
                | OFN_NODEREFERENCELINKS,
            ..Default::default()
        };
        // SAFETY: Options and all referenced buffers live through this synchronous call.
        if unsafe { GetOpenFileNameW(&mut options) } == 0 {
            return if unsafe { CommDlgExtendedError() } == 0 {
                Ok(None)
            } else {
                Err("文件选择窗口未能返回所选应用")
            };
        }
        let end = selected
            .iter()
            .position(|&ch| ch == 0)
            .ok_or("无法读取所选文件")?;
        Ok(Some(OsString::from_wide(&selected[..end]).into()))
    }

    pub(crate) fn check_local_file(path: &Path) -> Result<(), &'static str> {
        check_path(path, false)
    }

    pub(crate) fn check_local_dir(path: &Path) -> Result<(), &'static str> {
        check_path(path, true)
    }

    fn check_path(path: &Path, directory: bool) -> Result<(), &'static str> {
        let mut components = path.components().peekable();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(LOCAL_ERROR);
        };
        let letter = match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return Err(LOCAL_ERROR),
        };
        if components.next() != Some(Component::RootDir) {
            return Err(LOCAL_ERROR);
        }
        let root = [letter as u16, b':' as u16, b'\\' as u16, 0];
        // GetDriveTypeW: 2 = removable disk, 3 = fixed disk. Reject mapped network drives.
        if !matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3) {
            return Err(LOCAL_ERROR);
        }
        let mut partial = PathBuf::from(prefix.as_os_str());
        partial.push("\\");
        if directory && components.peek().is_none() {
            return Ok(());
        }
        while let Some(component) = components.next() {
            let Component::Normal(name) = component else {
                return Err(LOCAL_ERROR);
            };
            if name.encode_wide().any(|ch| ch == 0 || ch == b':' as u16) {
                return Err(LOCAL_ERROR);
            }
            partial.push(name);
            let info = fs::symlink_metadata(&partial).map_err(|_| FILE_ERROR)?;
            if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(LOCAL_ERROR);
            }
            if components.peek().is_none()
                && (if directory {
                    info.is_dir()
                } else {
                    info.is_file()
                })
            {
                return Ok(());
            }
        }
        Err(FILE_ERROR)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn nonlocal_paths_fail_before_metadata_lookup() {
            for path in [r"\\host\share\sample.exe", r"C:sample.exe", r"sample.exe"] {
                assert_eq!(check_local_file(Path::new(path)), Err(LOCAL_ERROR));
            }
        }
    }
}

#[cfg(windows)]
pub(crate) use platform::{check_local_dir, check_local_file, choose_file};

#[cfg(target_os = "macos")]
mod apple {
    use std::{
        ffi::{c_char, CStr, CString},
        path::{Path, PathBuf},
    };
    unsafe extern "C" {
        fn nd_dialog(kind: i32, title: *const c_char) -> *mut c_char;
        fn nd_local(path: *const c_char) -> bool;
    }

    fn dialog(kind: i32, title: &str) -> Result<Option<String>, &'static str> {
        let title = CString::new(title).map_err(|_| "标题无效")?;
        // The native dialog returns a strdup allocation, or null on cancel.
        unsafe {
            let ptr = nd_dialog(kind, title.as_ptr());
            if ptr.is_null() {
                return Ok(None);
            }
            let raw = CStr::from_ptr(ptr);
            let value = raw.to_str().map(str::to_owned).map_err(|_| "文本编码无效");
            use zeroize::Zeroize;
            std::slice::from_raw_parts_mut(ptr.cast::<u8>(), raw.to_bytes().len()).zeroize();
            libc::free(ptr.cast());
            value.map(Some)
        }
    }
    pub(crate) fn password(title: &str) -> Result<String, &'static str> {
        dialog(0, title)?.ok_or("已取消密码输入")
    }
    pub(crate) fn choose_file(
        _: &tauri::AppHandle,
        title: &str,
        _: &str,
    ) -> Result<Option<PathBuf>, &'static str> {
        Ok(dialog(1, title)?.map(PathBuf::from))
    }
    pub(crate) fn choose_folder() -> Result<Option<PathBuf>, &'static str> {
        Ok(dialog(2, "选择 NetDock singbox 或 v2rayN 数据目录")?.map(PathBuf::from))
    }
    pub(crate) fn check_local_file(path: &Path) -> Result<(), &'static str> {
        const ERROR: &str = "请选择可读的本地文件，不能使用链接或网络目录";
        if !path.is_absolute() || !path.is_file() || path.canonicalize().map_err(|_| ERROR)? != path
        {
            return Err(ERROR);
        }
        let raw = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| ERROR)?;
        if !unsafe { nd_local(raw.as_ptr()) } {
            return Err(ERROR);
        }
        Ok(())
    }
}
#[cfg(target_os = "macos")]
pub(crate) use apple::{check_local_file, choose_file, choose_folder, password};
