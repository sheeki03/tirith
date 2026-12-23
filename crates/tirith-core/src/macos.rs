//! The macOS clipboard and DNS settings.
//!
//! Both live in frameworks whose loading takes longer than an ordinary command
//! check, and a linked framework is loaded at every start. So nothing here
//! links them: the first use loads them. `crates/tirith/build.rs` keeps the
//! linker from adding Foundation for `objc2`, and `start_libraries.rs` checks
//! the finished program.

use std::ffi::{c_char, c_void, CStr};
use std::net::IpAddr;

use objc2::msg_send;
use objc2::rc::{autoreleasepool, Allocated, Retained};
use objc2::runtime::{AnyClass, AnyObject};

type Object = Retained<AnyObject>;

/// `NSUTF8StringEncoding`.
const UTF8: usize = 4;

/// Load a framework of the system. It stays loaded until the process ends.
fn load(framework: &CStr) -> Result<*mut c_void, String> {
    // SAFETY: the path is a constant inside the sealed system volume.
    let handle = unsafe { libc::dlopen(framework.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
    if handle.is_null() {
        return Err(format!("cannot load {}", framework.to_string_lossy()));
    }
    Ok(handle)
}

fn class(name: &CStr) -> Result<&'static AnyClass, String> {
    AnyClass::get(name).ok_or_else(|| format!("macOS has no class {}", name.to_string_lossy()))
}

fn is_a(object: &AnyObject, name: &CStr) -> bool {
    // SAFETY: every object of these frameworks answers `isKindOfClass:`.
    class(name).is_ok_and(|class| unsafe { msg_send![object, isKindOfClass: class] })
}

/// An `NSString`, which is also a `CFString`.
fn string(text: &str) -> Result<Object, String> {
    let class = class(c"NSString")?;
    // SAFETY: the bytes are valid UTF-8 of this length, and `init` copies them.
    let string: Option<Object> = unsafe {
        let new: Allocated<AnyObject> = msg_send![class, alloc];
        msg_send![
            new,
            initWithBytes: text.as_ptr().cast::<c_void>(),
            length: text.len(),
            encoding: UTF8,
        ]
    };
    string.ok_or_else(|| "cannot create a macOS string".to_string())
}

/// The text of an `NSString`. `None` for any other object, and for a string
/// that is not valid Unicode.
fn text(object: &AnyObject) -> Option<String> {
    if !is_a(object, c"NSString") {
        return None;
    }
    autoreleasepool(|_| {
        // SAFETY: the class was checked. The bytes belong to the pool, and are
        // copied before it ends.
        unsafe {
            let characters: usize = msg_send![object, length];
            let bytes: usize = msg_send![object, lengthOfBytesUsingEncoding: UTF8];
            let start: *const c_char = msg_send![object, UTF8String];
            // A string that cannot be converted reports no bytes.
            if start.is_null() || (bytes == 0 && characters > 0) {
                return None;
            }
            let bytes = std::slice::from_raw_parts(start.cast::<u8>(), bytes);
            String::from_utf8(bytes.to_vec()).ok()
        }
    })
}

/// The elements of an `NSArray`. `None` for any other object.
fn elements(object: &AnyObject) -> Option<Vec<Object>> {
    if !is_a(object, c"NSArray") {
        return None;
    }
    // SAFETY: the class was checked, and an array does not change its length
    // while it is retained here: the frameworks return immutable copies.
    unsafe {
        let count: usize = msg_send![object, count];
        Some(
            (0..count)
                .map(|index| msg_send![object, objectAtIndex: index])
                .collect(),
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DnsSettings {
    pub(crate) servers: Vec<IpAddr>,
    /// A local DNS proxy, as VPN clients install it, may use another port.
    pub(crate) port: Option<u16>,
    pub(crate) search: Vec<String>,
}

/// The DNS settings the system uses at the moment.
pub(crate) fn dns_settings() -> Result<DnsSettings, String> {
    load(c"/System/Library/Frameworks/Foundation.framework/Foundation")?;
    let library =
        load(c"/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration")?;
    // SAFETY: a constant name in a library that stays loaded.
    let copy_value = unsafe { libc::dlsym(library, c"SCDynamicStoreCopyValue".as_ptr()) };
    if copy_value.is_null() {
        return Err("macOS has no SCDynamicStoreCopyValue".to_string());
    }
    // SAFETY: the signature in `SCDynamicStore.h`. A null store is allowed.
    let copy_value: unsafe extern "C-unwind" fn(*const c_void, *const AnyObject) -> *mut AnyObject =
        unsafe { std::mem::transmute(copy_value) };
    autoreleasepool(|_| {
        let key = string("State:/Network/Global/DNS")?;
        // SAFETY: the key is a `CFString`. The caller owns the result.
        let settings =
            unsafe { Object::from_raw(copy_value(std::ptr::null(), Object::as_ptr(&key))) };
        read_dns(&*settings.ok_or("no DNS information in System Configuration")?)
    })
}

fn read_dns(settings: &AnyObject) -> Result<DnsSettings, String> {
    if !is_a(settings, c"NSDictionary") {
        return Err("DNS object in System Configuration is not a dictionary".to_string());
    }
    let value = |key: &str| -> Result<Option<Object>, String> {
        let key = string(key)?;
        // SAFETY: the class was checked.
        Ok(unsafe { msg_send![settings, objectForKey: &*key] })
    };
    let texts = |key: &str| -> Result<Option<Vec<String>>, String> {
        let Some(value) = value(key)? else {
            return Ok(None);
        };
        elements(&value)
            .and_then(|all| all.iter().map(|one| text(one)).collect())
            .map(Some)
            .ok_or_else(|| format!("{key} in System Configuration is not a list of text"))
    };
    let port = value("ServerPort")?
        .filter(|port| is_a(port, c"NSNumber"))
        .and_then(|port| {
            // SAFETY: the class was checked.
            let port: i64 = unsafe { msg_send![&*port, longLongValue] };
            u16::try_from(port).ok().filter(|port| *port != 0)
        });
    let servers = texts("ServerAddresses")?
        .ok_or("no ServerAddresses key in DNS info")?
        .iter()
        // A link-local server has a zone (`fe80::1%en0`), which is no address.
        .filter_map(|server| server.split('%').next()?.parse().ok())
        .collect();
    let search = texts("SearchDomains")?
        .unwrap_or_default()
        .iter()
        .flat_map(|domains| domains.split(|c: char| c.is_whitespace() || c == '\0'))
        .filter(|domain| !domain.is_empty())
        .map(str::to_string)
        .collect();
    Ok(DnsSettings {
        servers,
        port,
        search,
    })
}

/// The part of `arboard` that `clipboard.rs` uses.
pub(crate) mod clipboard {
    use super::*;

    /// `NSPasteboardTypeString`.
    const PLAIN_TEXT: &str = "public.utf8-plain-text";

    pub(crate) struct Clipboard {
        pub(super) pasteboard: Object,
    }

    #[derive(Debug)]
    pub(crate) enum Error {
        ContentNotAvailable,
        Other(String),
    }

    impl From<String> for Error {
        fn from(message: String) -> Self {
            Self::Other(message)
        }
    }

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::ContentNotAvailable => f.write_str("the clipboard holds no text"),
                Self::Other(message) => f.write_str(message),
            }
        }
    }

    impl Clipboard {
        pub(crate) fn new() -> Result<Self, Error> {
            load(c"/System/Library/Frameworks/AppKit.framework/AppKit")?;
            let class = class(c"NSPasteboard")?;
            // SAFETY: a class method without arguments. It returns nothing for
            // some background processes, despite its documentation.
            let pasteboard: Option<Object> = unsafe { msg_send![class, generalPasteboard] };
            pasteboard
                .map(|pasteboard| Self { pasteboard })
                .ok_or_else(|| Error::Other("macOS offers no clipboard here".to_string()))
        }

        /// The text of the first item that has any.
        pub(crate) fn get_text(&mut self) -> Result<String, Error> {
            autoreleasepool(|_| {
                let kind = string(PLAIN_TEXT)?;
                // SAFETY: a method of `NSPasteboard` without arguments.
                let items: Option<Object> =
                    unsafe { msg_send![&*self.pasteboard, pasteboardItems] };
                let items = items
                    .and_then(|items| elements(&items))
                    .ok_or_else(|| Error::Other("cannot read the macOS clipboard".to_string()))?;
                for item in items {
                    // SAFETY: a method of `NSPasteboardItem` with a string.
                    let found: Option<Object> = unsafe { msg_send![&*item, stringForType: &*kind] };
                    if let Some(found) = found {
                        // Never report such text as an empty clipboard.
                        return text(&found).ok_or_else(|| {
                            Error::Other("the clipboard text is not valid Unicode".to_string())
                        });
                    }
                }
                Err(Error::ContentNotAvailable)
            })
        }

        pub(crate) fn set_text(&mut self, content: String) -> Result<(), Error> {
            autoreleasepool(|_| {
                let content = string(&content)?;
                let list = class(c"NSArray")?;
                // SAFETY: `NSArray` holds the string, which can be written to a
                // pasteboard.
                let written = unsafe {
                    let _: isize = msg_send![&*self.pasteboard, clearContents];
                    let list: Option<Object> = msg_send![list, arrayWithObject: &*content];
                    list.is_some_and(|list| msg_send![&*self.pasteboard, writeObjects: &*list])
                };
                if written {
                    Ok(())
                } else {
                    Err(Error::Other("cannot write the macOS clipboard".to_string()))
                }
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::clipboard::{Clipboard, Error};
    use super::*;

    fn object(json: &str) -> Object {
        load(c"/System/Library/Frameworks/Foundation.framework/Foundation").unwrap();
        let class = class(c"NSJSONSerialization").unwrap();
        // SAFETY: `NSData` copies the bytes, and no error is requested.
        let object: Option<Object> = unsafe {
            let data: Option<Object> = msg_send![
                super::class(c"NSData").unwrap(),
                dataWithBytes: json.as_ptr().cast::<c_void>(),
                length: json.len(),
            ];
            let error: *mut *mut AnyObject = std::ptr::null_mut();
            msg_send![class, JSONObjectWithData: &*data.unwrap(), options: 0usize, error: error]
        };
        object.unwrap()
    }

    #[test]
    fn dns_settings_are_read_completely() {
        let read = |json: &str| read_dns(&object(json));
        assert_eq!(
            read(
                r#"{"ServerAddresses":["192.0.2.1","fe80::1%en0","none"],"ServerPort":5353,
                    "SearchDomains":["example.com. example.net","example.org"]}"#
            )
            .unwrap(),
            DnsSettings {
                servers: vec!["192.0.2.1".parse().unwrap(), "fe80::1".parse().unwrap()],
                port: Some(5353),
                search: ["example.com.", "example.net", "example.org"]
                    .map(String::from)
                    .to_vec(),
            }
        );
        for port in ["0", "-1", "65536", "\"53\""] {
            let json = format!(r#"{{"ServerAddresses":[],"ServerPort":{port}}}"#);
            assert_eq!(read(&json).unwrap().port, None, "{port}");
        }
        assert!(read("{}").unwrap_err().contains("ServerAddresses"));
        assert!(read(r#"["192.0.2.1"]"#).unwrap_err().contains("dictionary"));
        for wrong in [r#""192.0.2.1""#, "[1]", "{}"] {
            assert!(
                read(&format!(r#"{{"ServerAddresses":{wrong}}}"#)).is_err(),
                "{wrong}"
            );
        }
    }

    /// The answer matches what the system's own tool reports.
    #[test]
    fn dns_settings_match_scutil() {
        use std::io::Write;
        let mut tool = std::process::Command::new("/usr/sbin/scutil")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = tool.stdin.take().unwrap();
        input
            .write_all(b"show State:/Network/Global/DNS\n")
            .unwrap();
        drop(input);
        let output = String::from_utf8(tool.wait_with_output().unwrap().stdout).unwrap();
        match dns_settings() {
            Ok(settings) => {
                for server in settings.servers {
                    assert!(output.contains(&server.to_string()), "{server}\n{output}");
                }
            }
            Err(error) => assert!(output.contains("No such key"), "{error}\n{output}"),
        }
    }

    /// A clipboard of this test alone. The user's own one is never touched.
    struct Private(Clipboard);

    impl Private {
        fn new() -> Self {
            load(c"/System/Library/Frameworks/AppKit.framework/AppKit").unwrap();
            let class = class(c"NSPasteboard").unwrap();
            // SAFETY: a class method without arguments.
            let pasteboard: Option<Object> = unsafe { msg_send![class, pasteboardWithUniqueName] };
            Self(Clipboard {
                pasteboard: pasteboard.unwrap(),
            })
        }
    }

    impl Drop for Private {
        fn drop(&mut self) {
            // SAFETY: a method without arguments, on a board this test created.
            let _: () = unsafe { msg_send![&*self.0.pasteboard, releaseGlobally] };
        }
    }

    #[test]
    fn clipboard_text_survives_a_round_trip() {
        let mut private = Private::new();
        let board = &mut private.0;
        assert!(matches!(board.get_text(), Err(Error::ContentNotAvailable)));
        for text in [
            "",
            "plain",
            "nul \0 inside",
            "Grüße 👋\r\n\u{202e}hidden\u{200b}",
        ] {
            board.set_text(text.to_string()).unwrap();
            assert_eq!(board.get_text().unwrap(), text);
        }
    }

    /// Half of a surrogate pair is no text, and must not look like an empty one.
    #[test]
    fn invalid_unicode_is_not_empty_text() {
        let whole = string("👋").unwrap();
        // SAFETY: the string has two UTF-16 units.
        let half: Option<Object> = unsafe { msg_send![&*whole, substringToIndex: 1usize] };
        assert_eq!(text(&half.unwrap()), None);
        assert_eq!(text(&whole).as_deref(), Some("👋"));
    }
}
