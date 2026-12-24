#!/usr/bin/env bash
# Emit Windows temp-dir fixups when running under a POSIX shell on Windows
# (Git Bash / MSYS2 / Cygwin) and nothing anywhere else.
#
# Two failure modes of native tools spawned from those shells are covered:
#
# 1. The MSVC linker (link.exe) receives POSIX temp paths such as `/tmp`.
#    GetTempPath cannot use them, falls back to C:\WINDOWS — which a
#    normal user cannot write to — and the link dies with:
#        LINK : fatal error LNK1104: cannot open file "C:\WINDOWS\lnk{...}.tmp"
#    So TMP/TEMP are pointed at the real Windows temp directory, which is
#    also created if missing (a TMP pointing at a nonexistent directory
#    reproduces the exact same C:\WINDOWS fallback).
#
# 2. Even with TMP/TEMP set correctly, some MSYS2/make/cargo chains do not
#    propagate those variables down to link.exe. `/LTMPDIR` is passed on
#    the linker command line instead, which no environment quirk can strip:
#    every artifact linked for the windows-msvc host target (build scripts,
#    proc macros, hbi-gen) is affected, and the kernel's own target is not.
#
# Usage (safe on every platform — a no-op on Linux):
#
#     eval "$(bash scripts/win-tmp-env.sh)"

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        if command -v cygpath >/dev/null 2>&1; then
            mkdir -p /tmp 2>/dev/null || true
            _win_tmp="$(cygpath -w /tmp)"
            if [ -n "${_win_tmp}" ]; then
                printf 'export TMP="%s" TEMP="%s"\n' "${_win_tmp}" "${_win_tmp}"
                if [ -z "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS:-}" ]; then
                    printf 'export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-C link-arg=/LTMPDIR:%s"\n' "${_win_tmp}"
                fi
            fi
        fi
        ;;
esac
