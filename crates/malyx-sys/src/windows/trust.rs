use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use malyx_core::Signature;
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, TRUST_E_BAD_DIGEST, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrustEx,
};
use windows_sys::core::{PCWSTR, w};

use super::wide;

/// Asks Windows who signed a program, and whether it was modified since.
///
/// Nothing is downloaded: Malyx promises to stay offline. As a consequence, a
/// certificate that was cancelled recently may still be accepted.
pub fn signature(file: &File, path: &Path) -> Option<Signature> {
    let handle = file.as_raw_handle();
    let path = wide(path);
    let signature = match embedded(handle, &path) {
        // Most programs of Windows itself carry no signature: their
        // fingerprints are in signed lists, called catalogs.
        Signature::Unsigned => [w!("SHA256"), w!("SHA1")]
            .into_iter()
            .find_map(|algorithm| catalog(handle, &path, algorithm))
            .unwrap_or(Signature::Unsigned),
        signature => signature,
    };
    Some(signature)
}

fn embedded(file: HANDLE, path: &[u16]) -> Signature {
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file,
        ..Default::default()
    };
    verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info })
}

/// Looks for the file in the catalogs. `None` if no catalog knows it.
#[allow(unsafe_code)]
fn catalog(file: HANDLE, path: &[u16], algorithm: PCWSTR) -> Option<Signature> {
    let admin = CatalogAdmin::new(algorithm)?;
    let mut hash = [0_u8; 64];
    let mut size = hash.len() as u32;
    // SAFETY: the handles are open, and `size` announces the room in `hash`.
    let hashed = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut size, hash.as_mut_ptr(), 0)
    };
    if hashed == 0 {
        return None;
    }
    let hash = hash.get_mut(..size as usize)?;

    // SAFETY: the pointer and the size describe `hash`.
    let found = unsafe {
        CryptCATAdminEnumCatalogFromHash(admin.0, hash.as_ptr(), size, 0, ptr::null_mut())
    };
    if found == 0 {
        return None;
    }
    let mut catalog = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `found` was returned by the call above and is released once,
    // after its last use. `catalog` announces its own size.
    let located = unsafe {
        let located = CryptCATCatalogInfoFromContext(found, &mut catalog, 0);
        CryptCATAdminReleaseCatalogContext(admin.0, found, 0);
        located
    };
    if located == 0 {
        return None;
    }

    let tag: String = hash.iter().map(|byte| format!("{byte:02X}")).collect();
    let tag = wide(tag);
    let mut info = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: catalog.wszCatalogFile.as_ptr(),
        pcwszMemberTag: tag.as_ptr(),
        pcwszMemberFilePath: path.as_ptr(),
        hMemberFile: file,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: size,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    Some(verify(
        WTD_CHOICE_CATALOG,
        WINTRUST_DATA_0 {
            pCatalog: &mut info,
        },
    ))
}

#[allow(unsafe_code)]
fn verify(choice: u32, subject: WINTRUST_DATA_0) -> Signature {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    // An invalid window handle means that nobody is there to answer questions.
    // SAFETY: `data` announces its own size, `choice` tells which field of the
    // union is set, and what it points to is kept alive by the caller.
    let status = unsafe { WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) };
    let signature = match status {
        0 => Signature::Valid {
            signer: signer(data.hWVTStateData).unwrap_or_else(|| "unknown name".into()),
        },
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            Signature::Unsigned
        }
        TRUST_E_BAD_DIGEST => Signature::Altered,
        other => Signature::Untrusted {
            reason: io::Error::from_raw_os_error(other).to_string(),
        },
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: same structure as above. This frees what the first call kept.
    unsafe { WinVerifyTrustEx(INVALID_HANDLE_VALUE, &mut action, &mut data) };
    signature
}

/// Name in the certificate of the signer.
#[allow(unsafe_code)]
fn signer(state: HANDLE) -> Option<String> {
    let mut name = [0_u16; 256];
    // SAFETY: `state` comes from a successful check that is not closed yet.
    // Each pointer is tested before being used, and the size announced is the
    // one of `name`.
    let length = unsafe {
        let data = WTHelperProvDataFromStateData(state);
        if data.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(data, 0, 0, 0);
        if signer.is_null() {
            return None;
        }
        let certificate = WTHelperGetProvCertFromChain(signer, 0);
        if certificate.is_null() {
            return None;
        }
        CertGetNameStringW(
            (*certificate).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    // The length counts the final zero.
    let name = name.get(..(length as usize).checked_sub(1)?)?;
    (!name.is_empty()).then(|| String::from_utf16_lossy(name))
}

/// Access to the catalogs of the system.
struct CatalogAdmin(isize);

impl CatalogAdmin {
    #[allow(unsafe_code)]
    fn new(algorithm: PCWSTR) -> Option<Self> {
        let mut admin = 0;
        // SAFETY: `admin` is a valid place to write, `algorithm` ends with a
        // zero, and the other pointers are optional.
        let opened = unsafe {
            CryptCATAdminAcquireContext2(&mut admin, ptr::null(), algorithm, ptr::null(), 0)
        };
        (opened != 0).then_some(Self(admin))
    }
}

impl Drop for CatalogAdmin {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: opened in `new`, and released only here.
        unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn check(path: &Path) -> Signature {
        signature(&File::open(path).unwrap(), path).unwrap()
    }

    fn system(name: &str) -> std::path::PathBuf {
        Path::new(&std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join(name)
    }

    #[test]
    fn regression_13_signatures_are_really_checked() {
        // The first one carries its signature, the second one is in a catalog.
        for name in ["ntoskrnl.exe", "cmd.exe"] {
            let Signature::Valid { signer } = check(&system(name)) else {
                panic!("{name}: {:?}", check(&system(name)));
            };
            assert!(signer.contains("Microsoft"), "{name}: {signer}");
        }
        assert_eq!(
            check(&std::env::current_exe().unwrap()),
            Signature::Unsigned
        );
    }

    #[test]
    fn regression_13_a_modified_program_is_noticed() {
        let mut bytes = fs::read(system("ntoskrnl.exe")).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("modified.exe");
        fs::write(&path, bytes).unwrap();
        assert_eq!(check(&path), Signature::Altered);
    }
}
