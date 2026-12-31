#![no_main]

use malyx_known::Known;

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    if let Ok(known) = Known::from_text(bytes) {
        // What is written can always be read.
        let copy = Known::from_bytes(known.as_bytes().to_vec()).unwrap();
        assert_eq!(copy.len(), known.len());
    }
    if let Ok(known) = Known::from_bytes(bytes.to_vec()) {
        known.find(&[0; 32]);
        known.find(&[0xFF; 32]);
    }
});
