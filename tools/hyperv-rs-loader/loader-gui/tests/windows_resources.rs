#![cfg(windows)]

use std::os::windows::ffi::OsStrExt as _;
use std::{ffi::OsStr, ptr};
use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE},
    System::LibraryLoader::{
        EnumResourceNamesW, FindResourceW, LOAD_LIBRARY_AS_DATAFILE,
        LOAD_LIBRARY_AS_IMAGE_RESOURCE, LoadLibraryExW, LoadResource, LockResource, SizeofResource,
    },
};

struct ResourceImage(HMODULE);

impl ResourceImage {
    fn open() -> Self {
        let path: Vec<u16> = OsStr::new(env!("CARGO_BIN_EXE_loader-gui"))
            .encode_wide()
            .chain(Some(0))
            .collect();
        // DATAFILE/IMAGE_RESOURCE mappings read resources only: no entry point or
        // loader initialization is executed by this packaging check.
        let image = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        assert!(!image.is_null(), "map the native executable's resources");
        Self(image)
    }

    fn resource(&self, kind: usize) -> &[u8] {
        // Integer resource identifiers are encoded as low-valued PCWSTR values.
        let info = unsafe {
            FindResourceW(
                self.0,
                ptr::without_provenance(1),
                ptr::without_provenance(kind),
            )
        };
        assert!(!info.is_null(), "native resource type {kind} is missing");
        let length = unsafe { SizeofResource(self.0, info) } as usize;
        let loaded = unsafe { LoadResource(self.0, info) };
        assert!(
            !loaded.is_null() && length > 0,
            "load native resource {kind}"
        );
        let data = unsafe { LockResource(loaded) };
        assert!(!data.is_null(), "lock native resource {kind}");
        // The resource remains mapped for this ResourceImage's lifetime.
        unsafe { std::slice::from_raw_parts(data.cast(), length) }
    }
}

impl Drop for ResourceImage {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}

unsafe extern "system" fn count_manifests(
    _module: HMODULE,
    _kind: *const u16,
    _name: *const u16,
    context: isize,
) -> i32 {
    // EnumResourceNamesW is synchronous, so the caller's count remains live.
    unsafe { *(context as *mut usize) += 1 };
    1
}

#[test]
fn native_binary_embeds_one_merged_manifest_icon_and_version() {
    let image = ResourceImage::open();
    let mut manifests = 0usize;
    let enumerated = unsafe {
        EnumResourceNamesW(
            image.0,
            ptr::without_provenance(24),
            Some(count_manifests),
            (&raw mut manifests) as isize,
        )
    };
    assert_ne!(enumerated, 0, "enumerate native application manifests");
    assert_eq!(manifests, 1, "GPUI must not add a second manifest");
    let manifest = std::str::from_utf8(image.resource(24)).expect("UTF-8 application manifest");
    assert!(manifest.contains("level=\"requireAdministrator\""));
    assert!(manifest.contains("true/pm"));
    assert!(manifest.contains("PerMonitorV2"));
    assert!(manifest.contains("SegmentHeap"));
    assert!(manifest.contains("8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a"));
    assert!(!image.resource(14).is_empty(), "application group icon");
    let version = image.resource(16);
    for text in ["palepale-v", env!("CARGO_PKG_VERSION"), "loader-gui.exe"] {
        let encoded: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(
            version.windows(encoded.len()).any(|value| value == encoded),
            "version resource missing: {text}"
        );
    }
}
