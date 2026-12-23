use std::path::PathBuf;

fn main() {
    let vendor = PathBuf::from("../../third_party/uacpi");
    let sources = [
        "tables.c",
        "types.c",
        "uacpi.c",
        "utilities.c",
        "interpreter.c",
        "opcodes.c",
        "namespace.c",
        "stdlib.c",
        "opregion.c",
        "default_handlers.c",
        "io.c",
        "notify.c",
        "sleep.c",
        "registers.c",
        "resources.c",
        "event.c",
        "mutex.c",
        "osi.c",
    ];

    let mut build = cc::Build::new();
    // uACPI compiles into freestanding ELF objects for the kernel. On
    // Linux the cc crate picks the house gcc; on Windows that gcc emits
    // COFF, so the compiler is clang with an explicit ELF target triple.
    if cfg!(target_os = "windows") {
        build.compiler("clang");
    }
    build
        .include(vendor.join("include"))
        .define("UACPI_BAREBONES_MODE", None)
        .define("UACPI_USE_BUILTIN_STRING", None)
        .define("UACPI_DEFAULT_LOG_LEVEL", "UACPI_LOG_INFO")
        .flag_if_supported("-ffreestanding")
        .flag_if_supported("-fno-stack-protector")
        .warnings(true)
        .extra_warnings(true);
    // Bare-metal kernel objects use the large static code model. Host tests
    // link as PIE and therefore must retain cc-rs's default PIC mode.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        if cfg!(target_os = "windows") {
            build.flag("--target=x86_64-unknown-none-elf");
        }
        build
            .flag_if_supported("-fno-pic")
            .flag_if_supported("-mno-red-zone")
            .flag_if_supported("-mcmodel=large");
    }
    for source in sources {
        build.file(vendor.join("source").join(source));
    }
    build.compile("uacpi_barebones");

    println!("cargo:rerun-if-changed=../../third_party/uacpi/source");
    println!("cargo:rerun-if-changed=../../third_party/uacpi/include");
    println!("cargo:rerun-if-changed=../../third_party/uacpi/UPSTREAM");
}
