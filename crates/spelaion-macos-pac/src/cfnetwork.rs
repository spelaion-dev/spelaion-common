//! CFNetwork's function that runs an automatic proxy file, and all the `unsafe` of the repository.
//!
//! It is asked from one thread (`asking.rs`), which runs its run loop for the answers to arrive.
//! What was asked is named by a number, and CFNetwork is given the number, not a pointer: an answer
//! that came after nobody waits for it would find nothing to write over.

use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::{self, NonNull};
use std::thread;
use std::time::Duration;

use objc2_core_foundation::{
    CFArray, CFDictionary, CFError, CFNumber, CFRetained, CFRunLoop, CFRunLoopRunResult,
    CFRunLoopSource, CFStreamClientContext, CFString, CFType, CFURL,
};

use crate::list::{Entry, Kind, read};
use crate::{PacError, Proxy, Server};

/// What came for a question: its number, and what the file said.
pub(crate) type Said = (usize, Result<Vec<Proxy>, PacError>);

type List = CFArray<CFDictionary<CFString, CFType>>;

/// `CFProxyAutoConfigurationResultCallback`: the list and no error, or an error and no list. The
/// header does not mark that the list may be NULL, and it is.
type Callback = extern "C" fn(*mut c_void, Option<&List>, Option<&CFError>);

// SAFETY: as `CFNetwork/CFProxySupport.h` declares them (macOS 10.5 and later). The list is of
// dictionaries, and their keys are strings: the `kCFProxy…Key` below.
#[link(name = "CFNetwork", kind = "framework")]
unsafe extern "C" {
    safe static kCFProxyTypeKey: &'static CFString;
    safe static kCFProxyHostNameKey: &'static CFString;
    safe static kCFProxyPortNumberKey: &'static CFString;
    safe static kCFProxyTypeNone: &'static CFString;
    safe static kCFProxyTypeHTTP: &'static CFString;
    safe static kCFProxyTypeHTTPS: &'static CFString;
    safe static kCFProxyTypeSOCKS: &'static CFString;

    fn CFNetworkExecuteProxyAutoConfigurationURL(
        file: &CFURL,
        server: &CFURL,
        callback: Callback,
        context: &mut CFStreamClientContext,
    ) -> Option<NonNull<CFRunLoopSource>>;
}

/// `CFNetworkErrors.h`: the file is not there or it fails, and it asks for a password.
const PAC_FILE_ERROR: isize = 308;
const PAC_FILE_AUTH: isize = 309;

thread_local! {
    /// What arrived while this thread's run loop ran.
    static ARRIVED: RefCell<Vec<Said>> = const { RefCell::new(Vec::new()) };
}

/// A question that macOS has. Dropping it is how to stop waiting for its answer.
pub(crate) struct Asked(CFRetained<CFRunLoopSource>);

impl Drop for Asked {
    fn drop(&mut self) {
        // It also takes the source out of the run loop.
        self.0.invalidate();
    }
}

/// Asks what the file says for `server`. The answer arrives in [`run`], on this same thread, with
/// `number`.
pub(crate) fn ask(number: usize, file: &str, server: &Server) -> Result<Asked, PacError> {
    let file = url(file).ok_or(PacError::NotAnAddress)?;
    let server = url(&server.to_string()).ok_or(PacError::NotAServer)?;
    let run_loop = CFRunLoop::current().ok_or(PacError::NotRun)?;
    let mut context = CFStreamClientContext {
        version: 0,
        info: ptr::without_provenance_mut(number),
        retain: None,
        release: None,
        copyDescription: None,
    };
    // SAFETY: the function is declared as in its header, both addresses are live objects, and
    // `arrived` has the type of its callback. The context is copied before it returns; its `info`
    // is a number that is never followed, and with no `retain` nor `release` nobody else tries.
    let source =
        unsafe { CFNetworkExecuteProxyAutoConfigurationURL(&file, &server, arrived, &mut context) };
    let source = source.ok_or(PacError::NotRun)?;
    // SAFETY: the header marks the result `CF_RETURNS_RETAINED` (Xcode 26's; older ones say it in
    // words): it is a live source, and one count of it is ours to let go.
    let source = unsafe { CFRetained::from_raw(source) };
    run_loop.add_source(Some(&source), Some(&mode()));
    Ok(Asked(source))
}

/// Waits for answers to what this thread asked, until one arrives or for `time` at most.
pub(crate) fn run(time: Duration) -> Vec<Said> {
    let ended = CFRunLoop::run_in_mode(Some(&mode()), time.as_secs_f64(), true);
    let arrived = ARRIVED.take();
    if arrived.is_empty() && ended == CFRunLoopRunResult::Finished {
        // Nothing is left that could answer, so it did not wait: without this it would be called
        // again and again until the limit of what was asked.
        thread::sleep(time);
    }
    arrived
}

/// A mode of the run loop with nothing in it but these questions.
fn mode() -> CFRetained<CFString> {
    CFString::from_static_str("spelaion-macos-pac")
}

fn url(text: &str) -> Option<CFRetained<CFURL>> {
    CFURL::from_string(None, &CFString::from_str(text), None)
}

/// CFNetwork's callback. It is `extern "C"`, so a panic would stop the program here instead of
/// unwinding through CFNetwork.
extern "C" fn arrived(number: *mut c_void, list: Option<&List>, error: Option<&CFError>) {
    let said = match (list, error) {
        (Some(list), None) => read(
            (0..list.len())
                .filter_map(|n| list.get(n))
                .map(|found| entry(&found))
                .collect(),
        ),
        (_, Some(error)) => Err(match error.code() {
            PAC_FILE_ERROR => PacError::Failed,
            PAC_FILE_AUTH => PacError::NeedsPassword,
            code => PacError::NotDownloaded { code },
        }),
        (None, None) => Err(PacError::NotRun),
    };
    ARRIVED.with_borrow_mut(|arrived| arrived.push((number.addr(), said)));
}

fn entry(found: &CFDictionary<CFString, CFType>) -> Entry {
    let text = |key| found.get(key)?.downcast::<CFString>().ok();
    let kind = match text(kCFProxyTypeKey) {
        Some(kind) if *kind == *kCFProxyTypeNone => Kind::Directly,
        // "HTTPS" is the same proxy, when what it is for is an `https` server.
        Some(kind) if *kind == *kCFProxyTypeHTTP || *kind == *kCFProxyTypeHTTPS => Kind::Http,
        Some(kind) if *kind == *kCFProxyTypeSOCKS => Kind::Socks,
        Some(_) | None => Kind::Other,
    };
    // The port is a number, except when it is one macOS could not read: then it is a text.
    let port = found
        .get(kCFProxyPortNumberKey)
        .and_then(|port| port.downcast::<CFNumber>().ok());
    Entry {
        kind,
        host: text(kCFProxyHostNameKey).map(|host| host.to_string()),
        port: port.and_then(|port| port.as_i64()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Scheme;

    #[test]
    fn macos_is_told_that_nobody_waits_any_more() {
        let server = Server::new(Scheme::Https, "api.test", 443).unwrap();
        let asked = ask(1, "http://127.0.0.1:1/proxy.pac", &server).unwrap();
        let source = asked.0.clone();
        assert!(source.is_valid());
        drop(asked);
        assert!(!source.is_valid());
        // And no answer comes, although this one would at once.
        assert_eq!(run(Duration::from_millis(500)), []);
    }
}
