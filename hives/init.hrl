// HuesOS init boot configuration (HIVE source).
//
// Compiled to /etc/init.hcr in BOOTFS. Key paths map 1:1 onto the text
// keys init.conf used (see huesos-bootux::config::InitConfig::apply):
//   /init/log/screen        -> log.screen
//   /init/splash            -> splash
//   /init/splash/spinner    -> splash.spinner
//   /init/splash/top        -> splash.top      (#RRGGBB)
//   /init/splash/bottom     -> splash.bottom
//   /init/splash/accent     -> splash.accent
//   /init/splash/version    -> splash.version
//   /init/timeout/default   -> timeout.default
//   /init/timeout/<stage>   -> timeout.<stage>
//   /init/stage/<stage>           -> stage.<stage>        (weight)
//   /init/stage/<stage>/label     -> stage.<stage>.label
//   /init/stage/<stage>/timeout   -> stage.<stage>.timeout
// Kernel command-line `init.*` keys still override everything.

hive init {
    key "/log/screen" = false;
    key "/splash" = true;
    key "/splash/spinner" = true;
    key "/splash/top" = "#0A0E22";
    key "/splash/bottom" = "#04060E";
    key "/splash/accent" = "#5AC8FF";

    hive stage {
        // NOTE: no "/selftest" stage here. Mentioning a stage in
        // config *declares* it (stage_index appends on first use),
        // and production builds (no boot-selftest feature) never
        // begin the selftest stage, leaving it Pending forever —
        // which wedges init's drain wait. The selftest stage table
        // entry comes from with_default_stages() in those builds.
        key "/driver-manager" = 10;
        key "/storage" = 30;
        key "/storage/label" = "Probing storage controller";
        key "/shutdown-broker" = 8;
        key "/terminal" = 12;
    }

    hive timeout {
        key "/default" = 30;
        key "/storage" = 60;
    }
}
