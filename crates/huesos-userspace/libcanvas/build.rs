use std::env;
use std::path::PathBuf;

fn main() {
    let Ok(raw_manifest) = env::var("CARGO_MANIFEST_DIR") else {
        println!("cargo:warning=CARGO_MANIFEST_DIR not set; skipping Scudo build");
        return;
    };
    let manifest_dir = PathBuf::from(raw_manifest);
    let scudo_dir = manifest_dir.join("../../../third_party/scudo");
    let c_dir = manifest_dir.join("c");

    println!("cargo:rerun-if-changed={}", c_dir.display());
    println!("cargo:rerun-if-changed={}", scudo_dir.display());

    // Only compile real C++ LLVM Scudo Standalone into `local-heap` builds
    // (static Ring-3 services and `libcanvas.so`). `dyn-client` apps forward
    // all allocations to `libcanvas.so` via `canvas_alloc`/`canvas_free`.
    if env::var_os("CARGO_FEATURE_LOCAL_HEAP").is_none() {
        return;
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let windows_host = cfg!(target_os = "windows");
    let mut build = cc::Build::new();
    // The Scudo freestanding C++ objects must be ELF for the HuesOS
    // target. Linux keeps the house compilers (g++ for `none`, c++
    // otherwise, docs/BUILD.md); on Windows those only emit COFF, so
    // the build uses clang++ with an explicit ELF target triple.
    let compiler = if windows_host {
        "clang++"
    } else if target_os == "none" {
        "g++"
    } else {
        "c++"
    };
    let gcc_include = std::process::Command::new(compiler)
        .arg("-print-file-name=include")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s != "include");

    build
        .cpp(true)
        .compiler(compiler)
        .cpp_link_stdlib(None)
        .opt_level(2)
        .include(&c_dir)
        .include(c_dir.join("include"))
        .include(&scudo_dir)
        .include(scudo_dir.join("include"))
        .define("SCUDO_HUESOS_BUILD", "1")
        .define("SCUDO_USE_CUSTOM_CONFIG", "1")
        .define("SCUDO_HAS_PLATFORM_TLS_SLOT", "1")
        .define("SCUDO_PAGE_SIZE", "4096")
        .define("SCUDO_NO_TLS", "1")
        .flag("-std=c++17")
        .flag("-ffreestanding")
        .flag("-fno-exceptions")
        .flag("-fno-rtti")
        .flag("-fno-stack-protector")
        .flag("-fno-threadsafe-statics")
        .flag("-fno-use-cxa-atexit")
        .flag("-fno-builtin")
        .flag("-nostdinc")
        .flag("-nostdinc++")
        .flag("-fPIC")
        .flag("-fvisibility=hidden")
        .flag("-Wno-unused-parameter")
        .flag("-Wno-missing-field-initializers")
        .flag("-Wno-attributes")
        // Upstream Scudo checks `if (&computeHardwareCRC32 && ...)` for weak hooks.
        .flag("-Wno-address");

    if let Some(inc) = gcc_include {
        build.flag("-isystem").flag(inc);
    }

    if windows_host && target_os == "none" {
        build.flag("--target=x86_64-unknown-none-elf");
    }

    if target_os == "none" {
        build
            .flag("-mno-red-zone")
            .flag("-mno-mmx")
            .flag("-mno-sse")
            .flag("-mno-sse2")
            .flag("-mgeneral-regs-only");
    }

    for src in [
        "checksum.cpp",
        "common.cpp",
        "flags.cpp",
        "flags_parser.cpp",
        "mem_map.cpp",
        "release.cpp",
        "report.cpp",
        "string_utils.cpp",
        "timing.cpp",
    ] {
        build.file(scudo_dir.join(src));
    }
    build.file(c_dir.join("huesos_scudo_platform.cpp"));

    build.compile("huesos_scudo_cpp");
}
