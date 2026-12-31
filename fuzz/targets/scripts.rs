#![no_main]

use libfuzzer_sys::{Corpus, fuzz_target};
use malyx_formats::Container;

fuzz_target!(|bytes: &[u8]| -> Corpus {
    if Container::all(bytes) != [Container::Script] {
        return Corpus::Reject;
    }
    malyx_fuzz::walk(bytes);
    Corpus::Keep
});
