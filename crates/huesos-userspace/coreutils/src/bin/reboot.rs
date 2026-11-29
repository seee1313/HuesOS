//! `/bin/reboot.elf` — orderly hardware reboot utility.
//!
//! In interactive `hsh`, `reboot` delegates directly to `terminal` -> `init`
//! -> `DriverManager` (`HxFS` checkpoint) -> `shutdown-broker`.

#![no_std]
#![no_main]

use huesos_coreutils as cu;

cu::coreutil_entry!(run);

fn run() -> i32 {
    cu::errln("reboot: run `reboot` directly in hsh (supervisor capability withheld in subshell)");
    1
}
