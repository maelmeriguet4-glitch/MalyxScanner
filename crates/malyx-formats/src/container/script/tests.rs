//! The scripts below are harmless: they only show a message, or name a function
//! that is dangerous elsewhere without giving it anything to do.

use std::time::{Duration, Instant};

use malyx_core::Gap;

use super::super::tests::{Seen, gz, open};
use super::super::{Budget, Container};
use super::lexer::{Language, Lexer};

/// The script as the rules will see it.
fn decoded(script: &str) -> String {
    let seen = open(script.as_bytes());
    assert_eq!(seen.gaps, []);
    let views = seen
        .files
        .iter()
        .filter(|(name, _)| name == "decoded script");
    let views: Vec<_> = views.map(|(_, view)| view.as_slice()).collect();
    String::from_utf8(views.concat()).unwrap()
}

/// The words that the script hides.
fn hidden(script: &str) -> Vec<String> {
    let seen = open(script.as_bytes());
    assert!(seen.evidence.len() < 2);
    let message = seen.evidence.first().map(|found| found.summary.clone());
    let message = message.unwrap_or_default();
    message
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// Each expression of the first list must be replaced by the text that follows.
fn check(start: &str, call: impl Fn(&str) -> String, values: &[(&str, &str)]) {
    for (expression, value) in values {
        // Something decoded, so that the view is always given.
        let script = format!("{start}\n{}\n", call(expression));
        let view = decoded(&script);
        let line = view.lines().last().unwrap_or_default();
        assert_eq!(line, call(&format!("\"{value}\"")), "{expression}");
    }
}

#[test]
fn powershell_texts_are_put_together() {
    let start = "$seen = [char]65 + [char]66 + [char]67 + [char]68; $w = 'Hello'";
    let call = |text: &str| format!("Write-Output {text}");
    check(
        start,
        call,
        &[
            ("('Hel' + 'lo')", "Hello"),
            ("(\"{1}{0}\" -f 'lo', 'Hel')", "Hello"),
            ("(('olleH'[-1..-5]) -join '')", "Hello"),
            ("(-join ('Hello'[0..4]))", "Hello"),
            ("(-join [char[]](72, 101, 0x6C, 108, 111))", "Hello"),
            ("((72,101,108,108,111 | % { [char]$_ }) -join '')", "Hello"),
            (
                "((73,100,109,109,110 | ForEach-Object { [char]($_ -bxor 1) }) -join '')",
                "Hello",
            ),
            ("('Hexxo' -replace 'x', 'l')", "Hello"),
            ("('Hexxo'.Replace('x', 'l'))", "Hello"),
            ("('He','lo' -join 'l')", "Hello"),
            ("(('H-e-l-l-o' -split '-') -join '')", "Hello"),
            ("([string]::Join('', ('Hel', 'lo')))", "Hello"),
            (
                "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('SGVsbG8=')))",
                "Hello",
            ),
            (
                "([System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('SABlAGwAbABvAA==')))",
                "Hello",
            ),
            ("(\"$w-$(1 + 2)\")", "Hello-3"),
            ("($w.ToUpper() + $w.Substring(3))", "HELLOlo"),
            ("('lo'.Insert(0, 'Hel').(\"Tr\" + 'im').Invoke())", "Hello"),
            ("(\"He`l`lo\")", "Hello"),
            ("([char]72 + [char]105)", "Hi"),
        ],
    );
}

#[test]
fn javascript_texts_are_put_together() {
    let start = "var seen = \"\\x41\\x42\\x43\\x44\"; var w = 'Hello', f = String.fromCharCode;";
    let call = |text: &str| format!("console.log({text});");
    check(
        start,
        call,
        &[
            ("'Hel' + 'lo'", "Hello"),
            ("\"\\x48\\x65\\u006C\\x6c\\157\"", "Hello"),
            ("'olleH'.split('').reverse().join('')", "Hello"),
            ("'olleH'['split']('')['reverse']()['join']('')", "Hello"),
            (
                "String.fromCharCode(72, 0x65, 100 + 8, 109 ^ 1, 111)",
                "Hello",
            ),
            ("f(72) + f(105)", "Hi"),
            ("'H#e#l#l#o'.replace(/#/g, '')", "Hello"),
            ("unescape('%48%65%6C%6C%6F')", "Hello"),
            ("decodeURIComponent('%48%C3%A9')", "Hé"),
            ("atob('SGVsbG8=')", "Hello"),
            ("Buffer.from('SGVsbG8=', 'base64').toString()", "Hello"),
            ("['He', 'l', 'lo'][0] + ['l', 'lo'].join('')", "Hello"),
            ("w.charAt(0) + w.substr(1, 4)", "Hello"),
            ("w.length + ' letters'", "5 letters"),
            ("(1, 'Hel' + 'lo')", "Hello"),
        ],
    );
}

#[test]
fn visual_basic_texts_are_put_together() {
    let start = "seen = Chr(65) & Chr(66) & Chr(67) & Chr(68)\nw = \"Hello\"\nl = Array(72, 105)";
    let call = |text: &str| format!("MsgBox {text}");
    check(
        start,
        call,
        &[
            ("\"Hel\" & \"lo\"", "Hello"),
            ("\"He\" & Chr(108) & ChrW(&H6C) & Chr(100 + 11)", "Hello"),
            ("StrReverse(\"olleH\")", "Hello"),
            ("Replace(\"H#e#l#l#o\", \"#\", \"\")", "Hello"),
            ("Mid(\"-Hello-\", 2, 5)", "Hello"),
            ("Left(w, 1) & Right(w, 4)", "Hello"),
            ("Join(Array(\"Hel\", \"lo\"), \"\")", "Hello"),
            ("Join(Split(\"H.e.l.l.o\", \".\"), \"\")", "Hello"),
            ("Chr(l(0)) & Chr(l(1))", "Hi"),
            ("\"Hel\" & _\r\n    \"lo\"", "Hello"),
            ("LCase(\"HELLO\") & Len(w)", "hello5"),
            ("Chr(Asc(\"I\") - 1) & \"i\"", "Hi"),
        ],
    );
}

/// The values change while the script goes on.
#[test]
fn variables_and_loops_are_followed() {
    for (script, last) in [
        (
            "$text = ''\nforeach ($c in 73,100,109,109,110) { $text += [char]($c -bxor 1) }\nWrite-Output \"$text\"",
            "Write-Output \"Hello\"",
        ),
        (
            "var t = \"\\x48\\x65\";\nt += 'l';\nt = t + 'lo';\nconsole.log(t + '!');",
            "console.log(\"Hello!\");",
        ),
        (
            "t = Chr(72) & Chr(101) & Chr(108) & Chr(108)\nt = t & \"o\"\nMsgBox t & \"!\"",
            "MsgBox \"Hello!\"",
        ),
    ] {
        let view = decoded(script);
        assert_eq!(view.lines().last(), Some(last), "{view}");
    }
}

#[test]
fn hidden_dangerous_words_are_told() {
    for (script, words) in [
        (
            "Set s = CreateObject(\"WScr\" & \"ipt.Sh\" & Chr(101) & \"ll\")",
            &["wscript.shell"][..],
        ),
        (
            "& ('Invoke-' + 'Expression') 'Get-Date'",
            &["invoke-expression"],
        ),
        ("&('i'+'ex') 'Get-Date'", &["iex"]),
        ("I`nvoke-Ex`pression 'Get-Date'", &["invoke-expression"]),
        (
            "var s = new this['Active' + 'XObject']('Scripting.Dictionary');",
            &["activexobject"],
        ),
        (
            "var c = \"\\x63\\x68ild_pro\" + 'cess'; require(c);",
            &["child_process"],
        ),
        // Showing one of them is not hiding it, but the others still count.
        (
            "powershell\n$c = 'Net.Web' + 'Client'; $d = 'Down' + 'loadString' # downloadstring",
            &["downloadstring", "net.webclient"],
        ),
        (
            "powershell\n$c = 'Net.Web' + 'Client'\n# explained\nNew-Object Net.WebClient",
            &[],
        ),
    ] {
        assert_eq!(hidden(script), words, "{script}");
    }
}

/// A script can hide another one, which hides another one...
#[test]
fn the_content_of_every_loop_is_read() {
    for start in [
        "Get-Process | ForEach-Object {",
        "$x | % {",
        "1..5 | % {",
        "1..5 | % { $x | % {} ;",
        "gci | % { 1,2 | % {} ;",
        "foreach ($i in Get-Process) {",
        "foreach ($i in 1..3) { if ($i) { 1 }; ",
        "while ($true) {",
    ] {
        let script =
            format!("{start} $w = New-Object X; $w.('Down' + 'loadStr' + 'ing')('x'); 1 }}");
        assert_eq!(hidden(&script), ["downloadstring"], "{script}");
    }
}

#[test]
fn scripts_inside_scripts_are_read() {
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let mut script = "&('i' + 'ex') \"Write-Output Hello\"".to_owned();
    for _ in 0..5 {
        script = format!("powershell -NoProfile -e {}", base64(&wide(&script)));
    }
    let view = decoded(&script);
    assert!(
        view.ends_with("\"iex\") \"Write-Output Hello\"\"\"\"\"\"") || view.contains("&\"iex\" "),
        "{view}"
    );
    assert_eq!(hidden(&script), ["iex"]);
    let script = "var a = \"\\x65\\x76\\x61\\x6c('Scripting.' + 'FileSystem' + 'Object')\";";
    assert_eq!(hidden(script), ["scripting.filesystemobject"]);
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Base64 as attackers write it.
fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for part in bytes.chunks(3) {
        let bits = part
            .iter()
            .fold(0, |bits, byte| bits << 8 | u32::from(*byte))
            << (8 * (3 - part.len()));
        for index in 0..=part.len() {
            text.push(LETTERS[(bits >> (18 - 6 * index) & 63) as usize].into());
        }
        text.push_str(&"=="[part.len() - 1..][..if part.len() == 3 { 0 } else { 3 - part.len() }]);
    }
    text
}

#[test]
fn files_written_in_base64_are_given() {
    let mut windows = vec![0; 300];
    windows[..2].copy_from_slice(b"MZ");
    windows[0x3C] = 0x80;
    windows[0x80..0x84].copy_from_slice(b"PE\0\0");
    let mut linux = vec![0; 300];
    linux[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    linux[16] = 2;
    let archive = [&b"PK\x03\x04"[..], &[1; 300]].concat();
    for (content, is_program) in [(windows, true), (linux, true), (archive, false)] {
        for script in [
            format!("$b = [Convert]::FromBase64String('{}')", base64(&content)),
            format!("<binary>{}</binary> no script", base64(&content)),
        ] {
            let seen = open(script.as_bytes());
            let files = seen
                .files
                .iter()
                .filter(|(name, _)| name == "decoded data 1");
            let files: Vec<_> = files.map(|(_, bytes)| bytes).collect();
            assert_eq!(files, [&content], "{script}");
            let ids: Vec<_> = seen
                .evidence
                .iter()
                .map(|found| found.id.as_str())
                .collect();
            let expected: &[&str] = if is_program {
                &["malyx/program-in-script"]
            } else {
                &[]
            };
            assert_eq!(ids, expected, "{script}");
        }
    }
}

/// The start of a well-known example of encoded script.
#[test]
fn encoded_scripts_are_decoded() {
    let view = super::encoded::decode(b"before #@~^DgAAAA==\\ko$K6,JC");
    assert_eq!(view, b"before MsgBox \"H");
    assert!(super::encoded::is_encoded(b"before #@~^DgAAAA=="));
    assert!(!super::encoded::is_encoded(b"#@~^ is only a mark"));
    // What the encoder leaves as it is.
    let view = super::encoded::decode(b"#@~^BgAAAA==@!@#@&\xE9end");
    assert_eq!(&view[..4], b"<\r\n\xE9");
}

/// A command after a lot of useless text must not go unnoticed.
#[test]
fn a_text_that_is_only_partly_decompressed_is_reported() {
    let too_much = || vec![Gap::TooMuchContent];
    for (lines, gaps) in [
        (1_000, vec![]),
        (1_200_000, too_much()),
        (5_000_000, too_much()),
    ] {
        let text = gz("Write-Output 1\n".repeat(lines).as_bytes());
        let script = format!("iex ([Convert]::FromBase64String('{}'))", base64(&text));
        let seen = open(script.as_bytes());
        let found: Vec<_> = seen.gaps.into_iter().map(|(_, gap)| gap).collect();
        assert_eq!(found, gaps, "{lines}");
    }
}

#[test]
fn ordinary_scripts_have_nothing_to_decode() {
    for script in [
        "Set-Location $PSScriptRoot\nGet-ChildItem | ForEach-Object { $_.Name + '.bak' }\nInvoke-WebRequest $url",
        "const fs = require('fs');\nmodule.exports = (a, b) => fs.readFileSync(a + '/' + b);\n",
        "Sub Main()\n  Set s = CreateObject(\"WScript.Shell\")\n  s.Popup \"Hello \" & name\nEnd Sub\n",
        "Dear friend, here is a \"text\" that is not a script (at all) & more.",
        "[1, 2, 3]",
        // Loops in the pages of a manual, where an apostrophe hides a bracket.
        &"Try 1..9 | ForEach-Object { Start-Job { it's\n} } Invoke-Expression\n".repeat(50),
        "1..99999999 | ForEach-Object { Start-Job { Start-Sleep 1 } } # Invoke-Expression",
    ] {
        let seen = open(script.as_bytes());
        assert_eq!(seen.files, [], "{script}");
        assert!(seen.evidence.is_empty() && seen.gaps.is_empty(), "{script}");
    }
}

/// The letters of each language are told from its signs.
#[test]
fn every_byte_belongs_to_one_token() {
    let script = b"a.b('c\\'d') /* e */ + /f[/]/g - \"x\n `y` @\"z\n$q $(1) <# w #> [char]1 'don''t' &H41 _\n_x \xE9\xFF";
    for language in [
        Language::JavaScript,
        Language::PowerShell,
        Language::VisualBasic,
    ] {
        let mut lexer = Lexer::new(script, language);
        let mut at = 0;
        loop {
            let token = lexer.next();
            assert!(token.start >= at && token.end >= token.start);
            if token.end == token.start {
                break;
            }
            at = token.end;
        }
        assert_eq!(at as usize, script.len());
    }
}

/// Opens a script made to be slow or to stop the program, and returns what
/// could not be read.
fn attack(script: &str) -> Vec<Gap> {
    let start = Instant::now();
    let mut seen = Seen::default();
    Container::Script.open(
        script.as_bytes(),
        &Budget::new(Duration::from_secs(1)),
        &mut seen,
    );
    // Far more than the limit: the tests are not optimised.
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:.60} {:?}",
        script,
        start.elapsed()
    );
    seen.gaps.into_iter().map(|(_, gap)| gap).collect()
}

#[test]
fn hostile_scripts_neither_stop_nor_slow_the_program() {
    let many = |text: &str, count: usize| text.repeat(count);
    let mut nested = "iex 1".to_owned();
    for _ in 0..10 {
        nested = format!(
            "{}'powershell -e {}'",
            many("f(1+", 12),
            base64(&wide(&nested))
        );
    }
    let scripts = [
        // Deep
        format!("eval({}", many("(", 200_000)),
        format!("eval({}1", many("-", 200_000)),
        format!("eval({}", many("[", 200_000)),
        format!("eval({}", many("f(\"a\"+", 100_000)),
        format!("iex {}", many("[char]", 100_000)),
        format!("iex {}", many("\"$(", 100_000)),
        format!("iex {}1{}", many("\"$(", 60), many(")\"", 60)),
        format!("iex {}", many("% { 1 | ", 100_000)),
        format!("iex {}1{}", many("(1,2 | % { ", 60), many("})", 60)),
        nested,
        format!("$a = 1,2\n{}iex $a", many("$a = $a,1\n", 100_000)),
        format!("$a = 1,2\n{}iex $a", many("$a = @($a.split, 1)\n", 100_000)),
        format!("iex 'a'{}", many(".split", 100_000)),
        format!("var a = 'a';{}eval(a)", many("a = a.split;", 100_000)),
        format!("eval('a'{})", many(".split", 100_000)),
        format!("eval({})", many("a=", 100_000)),
        format!("iex {}", many("$a+=", 100_000)),
        format!("iex {}", many("1..9 | % { ", 100_000)),
        format!("iex 1; {}", many("foreach ($a in 1..9) { ", 50_000)),
        // Far too long, if done without care
        "$a = 'a' * 999999; iex $a.Replace('a', $a)".to_owned(),
        "$a = 'a' * 999999; iex ($a -replace 'a', $a)".to_owned(),
        "$a = 'a' * 999999; iex ((1..999999) -join $a)".to_owned(),
        "var a = 'a'.repeat(999999); eval(a.replace(/a/g, a) + a.replaceAll('a', a))".to_owned(),
        // Many times the same work
        many("var \"", 200_000),
        many("eval(/", 200_000),
        many("iex @'\n", 200_000),
        many("iex ${", 200_000),
        many("eval(/*", 200_000),
        format!("iex \"{}\"", many("${a", 200_000)),
        many("powershell -e AAAAAAAAAAAAAAAA", 50_000),
        many("#@~^AAAAAA==", 50_000),
        format!("eval(atob('{}'))", many("/e", 300_000)),
        many("#@~^", 200_000),
        format!(
            "iex $(1..999999 | % {{ 1..999999 | % {{ {} }} }})",
            many("'a' + 'b';", 100)
        ),
        format!(
            "$a = 'ab' * 999999\n{}",
            many("iex $a.Length + $a[1]\n", 50_000)
        ),
        format!(
            "$a = [char[]]('ab' * 9999999)\n{}",
            many("$b = $a.Length + $a[1]; iex 1\n", 50_000)
        ),
        format!(
            "$a = 'ab' * 999999\n$b = 'a+' * 999999\n{}",
            many("iex ($a -replace $b)\n", 5000)
        ),
        format!(
            "$a = 'ab' * 999999\n$b = 'a' * 200 + 'c'\n{}",
            many("iex ($a -replace $b)\n", 5000)
        ),
        // Too much memory
        format!("$a = 'ab'\n{}iex $a", many("$a = $a + $a\n", 1000)),
        format!("$a = 'ab'\n{}iex $a", many("$a += $a\n", 1000)),
        format!("$a = 1,2\n{}iex $a", many("$a += $a\n", 1000)),
        format!(
            "$a = 'ab'\n{}iex $a",
            many("$a = $a.Replace('a', 'aaaaaaaaaa')\n", 1000)
        ),
        format!(
            "$a = 'ab'\n{}iex $a",
            many("$a = '{0}{0}{0}{0}' -f $a\n", 1000)
        ),
        "iex ('a' * 999999999999999)".to_owned(),
        "iex ('a' * -1)".to_owned(),
        "iex (1..9223372036854775807)".to_owned(),
        "x = String(9999999999, \"a\") & Chr(-1) & Mid(\"a\", 0, -1) & Left(\"a\", -5)".to_owned(),
        "eval('a'.substr(-9223372036854775807, 9223372036854775807).slice(-9223372036854775807))"
            .to_owned(),
        "eval(9223372036854775807 + 1 - -9223372036854775807 * 2 % 0 / 0 << 99 >> -1)".to_owned(),
    ];
    std::thread::scope(|scope| {
        for scripts in scripts.chunks(scripts.len().div_ceil(4)) {
            // Far less than what the worker has.
            std::thread::Builder::new()
                .stack_size(1024 * 1024)
                .spawn_scoped(scope, move || {
                    for script in scripts {
                        attack(script);
                    }
                })
                .unwrap();
        }
    });
    // The limit is told.
    let endless = format!(
        "iex $(1..999999 | % {{ 1..999999 | % {{ {} }} }})",
        many("1;", 100)
    );
    let gaps = attack(&endless);
    assert!(
        matches!(gaps[..], [Gap::TooMuchContent | Gap::TimedOut { .. }]),
        "{gaps:?}"
    );
}
