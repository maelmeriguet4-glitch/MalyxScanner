#![no_main]

libfuzzer_sys::fuzz_target!(|bytes: &[u8]| malyx_fuzz::walk(bytes));
