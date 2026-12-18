//! Windows-only, read-only product identification. Version resources are not a trust check.

#[cfg(not(windows))]
mod platform {
    use tauri::AppHandle;

    const UNAVAILABLE: &str = "应用版本绑定仅在 Windows 上可用";

    pub fn bind(_: &AppHandle, _: &str) -> Result<Option<String>, &'static str> {
        Err(UNAVAILABLE)
    }

    pub fn version(_: &AppHandle, _: &str) -> Result<Option<String>, &'static str> {
        Err(UNAVAILABLE)
    }

    pub fn unbind(_: &AppHandle, _: &str) -> Result<(), &'static str> {
        Err(UNAVAILABLE)
    }
}

#[cfg(windows)]
mod platform {
    use std::{
        ffi::{c_void, OsString},
        fs, io,
        os::windows::{
            ffi::{OsStrExt, OsStringExt},
            fs::MetadataExt,
        },
        path::{Component, Path, PathBuf, Prefix},
        ptr::null_mut,
    };

    use tauri::{AppHandle, Manager};
    use windows_sys::Win32::{
        Storage::FileSystem::{
            GetDriveTypeW, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
            FILE_ATTRIBUTE_REPARSE_POINT, VFT_APP, VS_FIXEDFILEINFO,
        },
        UI::Controls::Dialogs::{
            CommDlgExtendedError, GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER,
            OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_NODEREFERENCELINKS, OFN_PATHMUSTEXIST,
            OPENFILENAMEW,
        },
    };

    const PATH_CAPACITY: usize = 32_768;
    const RECORD_ERROR: &str = "无法读取本地绑定记录，请重新绑定";
    const SAVE_ERROR: &str = "无法保存本地绑定记录";
    const MISMATCH: &str = "所选文件不是此应用的受支持程序，请选择应用主程序";
    const VERSION_ERROR: &str = "无法读取此文件的 Windows 版本信息，请重新选择应用主程序";
    const LOCAL_ERROR: &str = "仅支持本地磁盘上的应用主程序，不支持网络路径或链接";
    const FILE_ERROR: &str = "绑定文件已移动、删除或无法读取，请重新绑定";

    struct Product {
        record_name: &'static str,
        exe: &'static str,
        names: &'static [&'static str],
    }

    impl Product {
        fn by_id(id: &str) -> Result<Self, &'static str> {
            let (record_name, exe, names): (_, _, &[_]) = match id {
                "proxy" => ("proxy.path", "v2rayN.exe", &["v2rayN"]),
                "vpn" => (
                    "vpn.path",
                    "openconnect-gui.exe",
                    &["OpenConnect GUI", "OpenConnect-GUI"],
                ),
                "rules" => ("rules.path", "Proxifier.exe", &["Proxifier"]),
                _ => return Err("此应用不支持本地版本绑定"),
            };
            Ok(Self {
                record_name,
                exe,
                names,
            })
        }

        fn record(&self, app: &AppHandle) -> Result<PathBuf, &'static str> {
            let dir = app
                .path()
                .app_local_data_dir()
                .map_err(|_| "本地应用数据目录不可用")?;
            Ok(dir.join("app-bindings").join(self.record_name))
        }

        fn matches_name(&self, name: &str) -> bool {
            self.names
                .iter()
                .any(|expected| expected.eq_ignore_ascii_case(name.trim()))
        }
    }

    pub fn bind(app: &AppHandle, id: &str) -> Result<Option<String>, &'static str> {
        let product = Product::by_id(id)?;
        let Some(path) = choose_exe(app)? else {
            return Ok(None);
        };
        let version = inspect(&product, &path)?;
        let record = product.record(app)?;
        fs::create_dir_all(record.parent().ok_or(SAVE_ERROR)?).map_err(|_| SAVE_ERROR)?;
        save_path(&record, &path).map_err(|_| SAVE_ERROR)?;
        Ok(Some(version))
    }

    fn save_path(record: &Path, path: &Path) -> io::Result<()> {
        use io::Write;

        let tmp = record.with_extension("tmp");
        remove_record(&tmp)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        // Store only the selected path, in a format that preserves all Windows file names.
        let bytes: Vec<_> = path
            .as_os_str()
            .encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect();
        let result = file.write_all(&bytes);
        drop(file);
        let result = result.and_then(|()| fs::rename(&tmp, record));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }

    pub fn version(app: &AppHandle, id: &str) -> Result<Option<String>, &'static str> {
        use io::Read;

        let product = Product::by_id(id)?;
        let record = match fs::File::open(product.record(app)?) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(RECORD_ERROR),
        };
        let mut bytes = Vec::new();
        record
            .take((PATH_CAPACITY * 2) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| RECORD_ERROR)?;
        if bytes.is_empty() || bytes.len() >= PATH_CAPACITY * 2 || bytes.len() % 2 != 0 {
            return Err(RECORD_ERROR);
        }
        let wide: Vec<u16> = wide_units(&bytes).collect();
        if wide.contains(&0) {
            return Err(RECORD_ERROR);
        }
        inspect(&product, Path::new(&OsString::from_wide(&wide))).map(Some)
    }

    pub fn unbind(app: &AppHandle, id: &str) -> Result<(), &'static str> {
        let record = Product::by_id(id)?.record(app)?;
        const ERROR: &str = "无法删除本地绑定记录";
        remove_record(&record.with_extension("tmp")).map_err(|_| ERROR)?;
        remove_record(&record).map_err(|_| ERROR)
    }

    fn remove_record(path: &Path) -> io::Result<()> {
        match fs::remove_file(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn choose_exe(app: &AppHandle) -> Result<Option<PathBuf>, &'static str> {
        let window = app
            .get_webview_window("main")
            .ok_or("无法打开文件选择窗口")?;
        let owner = window.hwnd().map_err(|_| "无法打开文件选择窗口")?;
        let title: Vec<u16> = "选择应用主程序\0".encode_utf16().collect();
        let filter: Vec<u16> = "应用程序 (*.exe)\0*.exe\0\0".encode_utf16().collect();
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

    fn inspect(product: &Product, path: &Path) -> Result<String, &'static str> {
        if !path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| product.exe.eq_ignore_ascii_case(name))
        {
            return Err(MISMATCH);
        }
        check_local_file(path)?;
        let path: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: The path is absolute and NUL-terminated, and the second call receives the
        // exact sized writable buffer required by the first.
        let data = unsafe {
            let mut unused = 0;
            let size = GetFileVersionInfoSizeW(path.as_ptr(), &mut unused);
            if size == 0 || size > 1024 * 1024 {
                return Err(VERSION_ERROR);
            }
            let mut data = vec![0u8; size as usize];
            if GetFileVersionInfoW(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) == 0 {
                return Err(VERSION_ERROR);
            }
            data
        };
        identify(product, &data)
    }

    fn check_local_file(path: &Path) -> Result<(), &'static str> {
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
            if components.peek().is_none() && info.is_file() {
                return Ok(());
            }
        }
        Err(FILE_ERROR)
    }

    fn identify(product: &Product, data: &[u8]) -> Result<String, &'static str> {
        let fixed = query(data, "\\", 1)
            .filter(|bytes| bytes.len() >= size_of::<VS_FIXEDFILEINFO>())
            .ok_or(VERSION_ERROR)?;
        // SAFETY: The view is within the data buffer, large enough, and contains plain integers.
        let fixed = unsafe { fixed.as_ptr().cast::<VS_FIXEDFILEINFO>().read_unaligned() };
        if fixed.dwSignature != 0xfeef04bd || fixed.dwFileType != VFT_APP as u32 {
            return Err(MISMATCH);
        }
        let translations = query(data, "\\VarFileInfo\\Translation", 1).unwrap_or_default();
        let codes = translations
            .as_chunks::<4>()
            .0
            .iter()
            .take(64)
            .map(|&[a, b, c, d]| (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d])));
        let matched = codes
            .chain([(0x0409, 0x04b0), (0x0409, 0x04e4)])
            .any(|(lang, code)| {
                ["ProductName", "FileDescription"].into_iter().any(|field| {
                    let key = format!("\\StringFileInfo\\{lang:04x}{code:04x}\\{field}");
                    query(data, &key, 2).is_some_and(|bytes| {
                        let chars: Vec<_> = wide_units(bytes).take_while(|&ch| ch != 0).collect();
                        String::from_utf16(&chars).is_ok_and(|name| product.matches_name(&name))
                    })
                })
            });
        if !matched {
            return Err(MISMATCH);
        }
        // Only return numeric version words, never arbitrary version-resource strings.
        let (mut ms, mut ls) = (fixed.dwProductVersionMS, fixed.dwProductVersionLS);
        if ms == 0 && ls == 0 {
            (ms, ls) = (fixed.dwFileVersionMS, fixed.dwFileVersionLS);
        }
        if ms == 0 && ls == 0 {
            return Err(VERSION_ERROR);
        }
        Ok(format!(
            "{}.{}.{}.{}",
            ms >> 16,
            ms & 0xffff,
            ls >> 16,
            ls & 0xffff
        ))
    }

    fn wide_units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
    }

    fn query<'a>(data: &'a [u8], key: &str, unit_bytes: usize) -> Option<&'a [u8]> {
        let key: Vec<_> = key.encode_utf16().chain(Some(0)).collect();
        let mut output: *mut c_void = null_mut();
        let mut len = 0;
        // SAFETY: Data was filled by GetFileVersionInfoW and key is NUL-terminated.
        if unsafe { VerQueryValueW(data.as_ptr().cast(), key.as_ptr(), &mut output, &mut len) } == 0
        {
            return None;
        }
        let offset = (output as usize).checked_sub(data.as_ptr() as usize)?;
        let end = offset.checked_add((len as usize).checked_mul(unit_bytes)?)?;
        data.get(offset..end)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn managed_products_match_exact_names_only() {
            let vpn = Product::by_id("vpn").unwrap();
            assert!(vpn.matches_name("openconnect-gui"));
            assert!(!vpn.matches_name("OpenConnect"));
            assert!(!vpn.matches_name("OpenConnect-GUI installer"));
            assert!(!vpn.matches_name("v2rayN"));
            for linked in ["codex", "claude", "anti", "game"] {
                assert!(Product::by_id(linked).is_err());
            }
            assert!(Product::by_id("../proxy").is_err());
        }

        fn utf16(key: &str) -> Vec<u8> {
            key.encode_utf16()
                .chain(Some(0))
                .flat_map(u16::to_le_bytes)
                .collect()
        }

        // Build an in-memory VS_VERSIONINFO fixture; no installed app or selected path needed.
        fn block(key: &str, text: bool, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
            let mut bytes = vec![0; 2];
            bytes.extend(((value.len() / if text { 2 } else { 1 }) as u16).to_le_bytes());
            bytes.extend(u16::from(text).to_le_bytes());
            bytes.extend(utf16(key));
            bytes.resize(bytes.len().next_multiple_of(4), 0);
            bytes.extend(value);
            for child in children {
                bytes.resize(bytes.len().next_multiple_of(4), 0);
                bytes.extend(child);
            }
            let size = (bytes.len() as u16).to_le_bytes();
            bytes[..2].copy_from_slice(&size);
            bytes
        }

        #[test]
        fn version_resource_requires_identity_and_returns_only_numeric_version() {
            let fixed: Vec<_> = [
                0xfeef04bd_u32,
                0x00010000,
                1,
                0,
                0x00070003,
                0x00020000,
                0,
                0,
                4,
                1,
                0,
                0,
                0,
            ]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
            let names = block("ProductName", true, &utf16("v2rayN"), &[]);
            let values = block("080404b0", true, &[], &[names]);
            let strings = block("StringFileInfo", true, &[], &[values]);
            let translation = block("Translation", false, &[4, 8, 0xb0, 4], &[]);
            let vars = block("VarFileInfo", true, &[], &[translation]);
            let data = block("VS_VERSION_INFO", false, &fixed, &[strings, vars]);
            assert_eq!(
                identify(&Product::by_id("proxy").unwrap(), &data),
                Ok("7.3.2.0".into())
            );
            assert_eq!(
                identify(&Product::by_id("rules").unwrap(), &data),
                Err(MISMATCH)
            );
        }

        #[test]
        fn nonlocal_paths_fail_before_metadata_lookup() {
            for path in [r"\\host\share\v2rayN.exe", r"C:v2rayN.exe", r"v2rayN.exe"] {
                assert_eq!(check_local_file(Path::new(path)), Err(LOCAL_ERROR));
            }
        }
    }
}

pub use platform::{bind, unbind, version};
