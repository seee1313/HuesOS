#!/usr/bin/env bash
# Emit `export TMP=... TEMP=...` lines when running under a POSIX shell on
# Windows (Git Bash / MSYS2 / Cygwin) and nothing anywhere else.
#
# Native Windows tools spawned from those shells receive POSIX temp paths
# such as `/tmp`. The MSVC linker (link.exe) cannot use those: GetTempPath
# then falls back to C:\WINDOWS, which a normal user cannot write to, and
# the link dies with `LNK1104: cannot open file C:\WINDOWS\lnk{...}.tmp`.
# Pointing TMP/TEMP at the real Windows temp directory fixes that.
#
# Usage (safe on every platform — a no-op on Linux):
#
#     eval "$(bash scripts/win-tmp-env.sh)"

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        if command -v cygpath >/dev/null 2>&1; then
            _win_tmp="$(cygpath -w /tmp)"
            if [ -n "${_win_tmp}" ]; then
                printf 'export TMP="%s" TEMP="%s"\n' "${_win_tmp}" "${_win_tmp}"
            fi
        fi
        ;;
esac
