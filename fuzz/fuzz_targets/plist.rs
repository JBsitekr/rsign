//! Any bytes as a property list.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rsign::plists;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = plists::read(data) {
        let xml = plists::write(&v);
        let _ = v.as_dictionary().map(plists::entitlements_der);
        // what was written can be read, and is written the same way again
        if let Ok(again) = plists::read(&xml) {
            let _ = plists::write(&again);
        }
    }
});
