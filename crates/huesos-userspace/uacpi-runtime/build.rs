use std::path::PathBuf;

fn main() {
    let vendor = PathBuf::from("../../../third_party/uacpi");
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
    // uACPI compiles into freestanding ELF objects for the HuesOS
    // userspace target. On Linux the cc crate picks the house gcc; on
    // Windows that gcc emits COFF, so the compiler is clang with an
    // explicit ELF target triple.
    if cfg!(target_os = "windows") {
        build.compiler("clang");
    }
    build
        .include(vendor.join("include"))
        .define("UACPI_USE_BUILTIN_STRING", None)
        .define("UACPI_NATIVE_ALLOC_ZEROED", None)
        .define("UACPI_SIZED_FREES", None)
        .define("HUESOS_UACPI_RUST_PRIMITIVES", None)
        .define("HUESOS_UACPI_RUST_ARCHIVE", None)
        .define("HUESOS_UACPI_RUST_PCI", None)
        .define("HUESOS_UACPI_RUST_IO", None)
        .define("HUESOS_UACPI_RUST_WORK", None)
        .define("HUESOS_UACPI_RUST_LOG", None)
        .define("UACPI_DEFAULT_LOG_LEVEL", "UACPI_LOG_INFO")
        .flag_if_supported("-ffreestanding")
        .flag_if_supported("-fno-stack-protector")
        .warnings(true)
        .extra_warnings(true);
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        if cfg!(target_os = "windows") {
            build.flag("--target=x86_64-unknown-none-elf");
        }
        build
            .flag_if_supported("-fno-pic")
            .flag_if_supported("-mno-red-zone")
            .flag_if_supported("-mcmodel=small");
    }
    for source in sources {
        build.file(vendor.join("source").join(source));
    }
    build.file("src/host_stubs.c");
    build.file("src/uacpi_shim.c");
    build.compile("huesos_uacpi_runtime_fail_closed");

    println!("cargo:rerun-if-changed=../../../third_party/uacpi/source");
    println!("cargo:rerun-if-changed=../../../third_party/uacpi/include");
    println!("cargo:rerun-if-changed=../../../third_party/uacpi/UPSTREAM");
    println!("cargo:rerun-if-changed=src/host_stubs.c");
    println!("cargo:rerun-if-changed=src/hotplug.h");
    println!("cargo:rerun-if-changed=src/uacpi_shim.c");
}
