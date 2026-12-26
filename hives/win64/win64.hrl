// Win64 registry redirection hive (HIVE source) -> embedded in
// advapi32.dll by the PE runtime build.
//
// advapi32's RegOpenKeyEx*/RegQueryValueEx* resolve against this tree:
//   HKEY_LOCAL_MACHINE\SOFTWARE\Vendor\App\Version
//     -> /win64/HKLM/SOFTWARE/Vendor/App/Version
// String values are REG_SZ, integers are REG_DWORD, `hex:`prefixed
// strings are REG_BINARY (raw bytes after the prefix, hex-decoded).
// Anything not present here keeps the historical stub behaviour
// (ERROR_FILE_NOT_FOUND), so unported apps fail exactly as before.

hive win64 {
    hive HKLM {
        hive SOFTWARE {
            hive HuesOS {
                key "/Compat/Version" = "1.0";
                key "/Compat/Edition" = "HuesOS-PE";
                key "/Compat/Build" = 1;
            }
            hive Microsoft {
                hive Windows {
                    hive CurrentVersion {
                        key "/ProductName" = "HuesOS";
                        key "/CurrentBuild" = "1";
                    }
                }
            }
        }
    }

    hive HKCU {
        hive SOFTWARE {
            hive HuesOS {
                key "/UserName" = "user";
            }
        }
    }
}
