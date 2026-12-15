//! Small files: the wallet and the window settings. In a browser there are no
//! files, so the same names become keys in the page's local storage.
use std::io;
use std::path::Path;

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use super::*;
    use std::io::Write;

    pub fn read(p: &Path) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(p) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    /// Replace atomically: a crash leaves either the old contents or the new.
    /// `private` files can only be read by their owner.
    pub fn write(p: &Path, data: &[u8], private: bool) -> io::Result<()> {
        let tmp = p.with_extension("tmp");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if private {
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        }
        let _ = private;
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, p)
    }
    pub fn copy(from: &Path, to: &Path) -> io::Result<()> {
        std::fs::copy(from, to).map(|_| ())
    }
}

#[cfg(target_arch = "wasm32")]
mod imp {
    use super::*;

    fn storage() -> io::Result<web_sys::Storage> {
        web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .ok_or_else(|| io::Error::other("This browser does not allow saving data for this page."))
    }
    fn key(p: &Path) -> String {
        format!("yive:{}", p.display())
    }
    pub fn read(p: &Path) -> io::Result<Option<Vec<u8>>> {
        let v = storage()?.get_item(&key(p)).map_err(|_| io::Error::other("cannot read browser storage"))?;
        Ok(v.map(String::into_bytes))
    }
    pub fn write(p: &Path, data: &[u8], _private: bool) -> io::Result<()> {
        let text = std::str::from_utf8(data).map_err(|_| io::Error::other("only text can be stored"))?;
        storage()?
            .set_item(&key(p), text)
            .map_err(|_| io::Error::other("The browser refused to save. Its storage may be full or turned off."))
    }
    pub fn copy(from: &Path, to: &Path) -> io::Result<()> {
        match read(from)? {
            Some(b) => write(to, &b, true),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }
}

pub use imp::*;
