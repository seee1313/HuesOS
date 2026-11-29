//! `/bin/poweroff.elf` — orderly ACPI S5 power-off utility.
//!
//! In interactive `hsh`, `poweroff` delegates directly to `terminal` -> `init`
//! -> `DriverManager` (`HxFS` checkpoint + `_PTS(5)`) -> `shutdown-broker`.

#![no_std]
#![no_main]

use huesos_coreutils as cu;

cu::coreutil_entry!(run);

fn run() -> i32 {
    cu::errln(
        "poweroff: run `poweroff` directly in hsh (supervisor capability withheld in subshell)",
    );
    1
}
