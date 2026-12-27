#include <uacpi/acpi.h>
#include <uacpi/context.h>
#include <uacpi/internal/context.h>
#include <uacpi/internal/opregion.h>
#include <uacpi/internal/types.h>
#include <uacpi/kernel_api.h>
#include <uacpi/internal/log.h>
#include <uacpi/namespace.h>
#include <uacpi/osi.h>
#include <uacpi/opregion.h>
#include <uacpi/platform/libc.h>
#include <uacpi/resources.h>
#include <uacpi/sleep.h>
#include <uacpi/status.h>
#include <uacpi/tables.h>
#include <uacpi/uacpi.h>
#include <uacpi/utilities.h>

#include "hotplug.h"

static _Alignas(16) struct acpi_facs g_local_facs;

/*
 * Thin C bridge between uACPI's typed region/lifecycle structs and the safe
 * Rust broker/runtime boundary. Keeping struct unpacking here avoids mirroring
 * internal uACPI C layouts in Rust and keeps Rust callback code unsafe-free.
 */

extern int hues_mmio_region_read(uacpi_u64 address, uacpi_u8 width, uacpi_u64 *out_value);
extern int hues_mmio_region_write(uacpi_u64 address, uacpi_u8 width, uacpi_u64 value);

struct hues_mmio_region_ctx {
    uacpi_u64 base;
    uacpi_u64 length;
};

static void hues_free_sized(void *ptr, uacpi_size size)
{
#ifdef UACPI_SIZED_FREES
    uacpi_kernel_free(ptr, size);
#else
    (void)size;
    uacpi_kernel_free(ptr);
#endif
}

static uacpi_status hues_system_memory_region_handler(
    uacpi_region_op op,
    uacpi_handle op_data)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH: {
        uacpi_region_attach_data *data = (uacpi_region_attach_data *)op_data;
        uacpi_u64 base = data->generic_info.base;
        uacpi_u64 length = data->generic_info.length;
        struct hues_mmio_region_ctx *ctx;

        if (length == 0 || base > (UINT64_MAX - length))
            return UACPI_STATUS_INVALID_ARGUMENT;

        ctx = (struct hues_mmio_region_ctx *)uacpi_kernel_alloc(sizeof(*ctx));
        if (ctx == UACPI_NULL)
            return UACPI_STATUS_OUT_OF_MEMORY;

        ctx->base = base;
        ctx->length = length;
        data->out_region_context = ctx;
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_DETACH: {
        uacpi_region_detach_data *data = (uacpi_region_detach_data *)op_data;
        if (data->region_context != UACPI_NULL)
            hues_free_sized(data->region_context, sizeof(struct hues_mmio_region_ctx));
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_READ:
    case UACPI_REGION_OP_WRITE: {
        uacpi_region_rw_data *data = (uacpi_region_rw_data *)op_data;
        struct hues_mmio_region_ctx *ctx =
            (struct hues_mmio_region_ctx *)data->region_context;
        uacpi_u64 end;
        if (ctx == UACPI_NULL || data->byte_width == 0)
            return UACPI_STATUS_INVALID_ARGUMENT;
        if (data->address < ctx->base)
            return UACPI_STATUS_INVALID_ARGUMENT;
        if (data->address > UINT64_MAX - data->byte_width)
            return UACPI_STATUS_INVALID_ARGUMENT;
        end = data->address + data->byte_width;
        if (end > ctx->base + ctx->length)
            return UACPI_STATUS_INVALID_ARGUMENT;

        if (op == UACPI_REGION_OP_READ) {
            return (uacpi_status)hues_mmio_region_read(
                data->address, data->byte_width, &data->value);
        }
        return (uacpi_status)hues_mmio_region_write(
            data->address, data->byte_width, data->value);
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

/*
 * Log every \\_OSI query: real firmware records OSYS from these probes,
 * and the boot console line tells us which interfaces were queried.
 */
static uacpi_bool hues_osi_query_logger(
    const uacpi_char *name, uacpi_bool supported)
{
    uacpi_info("hues: \\_OSI query \"%s\" => %d", name,
               supported ? 1 : 0);
    return supported;
}

static void hues_install_osi_logger(void)
{
    (void)uacpi_set_interface_query_handler(hues_osi_query_logger);
}

static void hues_cache_s5_after_load(void);
static void hues_reset_cached_s5(void);
static int hues_cached_s5_values(uacpi_u8 *out_typa, uacpi_u8 *out_typb);
static void hues_probe_s5(
    uacpi_u8 *out_avail,
    uacpi_u8 *out_typa,
    uacpi_u8 *out_typb,
    uacpi_u8 *out_diag,
    uacpi_u8 *out_status_code);

int hues_uacpi_load_namespace(
    uacpi_u32 loop_timeout_secs,
    uacpi_u32 max_stack_depth)
{
    uacpi_status st;
    extern void hues_ec_reset_state(void);
    hues_ec_reset_state();
    hues_reset_cached_s5();

    uacpi_context_set_loop_timeout(loop_timeout_secs);
    uacpi_context_set_max_call_stack_depth(max_stack_depth);

    st = uacpi_initialize(UACPI_FLAG_NO_ACPI_MODE);
    if (st != UACPI_STATUS_OK)
        return (int)st;

    /* Install before namespace_load so module-level _OSI probes log. */
    hues_install_osi_logger();

    /*
     * uACPI 7.0.0 verifies the exact callback passed to uninstall; the
     * default SystemMemory handler is file-static inside
     * default_handlers.c, so look up whichever handler is currently
     * installed on the root and pass its callback through.
     */
    {
        uacpi_address_space_handlers *handlers;
        uacpi_address_space_handler *handler;

        handlers =
            uacpi_node_get_address_space_handlers(uacpi_namespace_root());
        if (handlers != UACPI_NULL) {
            for (handler = handlers->head; handler != UACPI_NULL;
                 handler = handler->next) {
                if (handler->space == UACPI_ADDRESS_SPACE_SYSTEM_MEMORY) {
                    (void)uacpi_uninstall_address_space_handler(
                        uacpi_namespace_root(),
                        UACPI_ADDRESS_SPACE_SYSTEM_MEMORY, handler->callback);
                    break;
                }
            }
        }
    }

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(),
        UACPI_ADDRESS_SPACE_SYSTEM_MEMORY,
        hues_system_memory_region_handler,
        UACPI_NULL);
    if (st != UACPI_STATUS_OK)
        return (int)st;

    st = uacpi_namespace_load();
    if (st == UACPI_STATUS_OK && g_uacpi_rt_ctx.facs != UACPI_NULL) {
        /*
         * Ring-3 maps the ACPI table archive read-only and FACS may not be
         * 4-byte aligned inside the packed archive. Copy FACS into aligned
         * process-local writable memory so Global Lock cmpxchg operations
         * never fault on the immutable archive VMO or write to physical RAM.
         */
        uacpi_memcpy(&g_local_facs, g_uacpi_rt_ctx.facs, sizeof(g_local_facs));
        g_local_facs.global_lock = 0;
        g_uacpi_rt_ctx.facs = &g_local_facs;
    }
    if (st == UACPI_STATUS_OK) {
        hues_cache_s5_after_load();
    }
    return (int)st;
}

static void hues_ensure_ec_handler(void);
static void hues_ec_arm_from_channel(void);

/* EC state (defined here because namespace initialization at the top of
 * this file already touches it). */
static int g_hues_ec_installed = 0;
static int g_hues_ec_hw_present = 0;
static int g_hues_ec_handler_installed = 0;
static int g_hues_ec_reg_done = 0;
static int g_hues_ec_armed_logged = 0;
static uacpi_u32 g_hues_ec_read_failures = 0;
static uacpi_handle g_hues_ec_data_io = UACPI_NULL;
static uacpi_handle g_hues_ec_cmd_io = UACPI_NULL;

int hues_uacpi_initialize_namespace(
    uacpi_u32 loop_timeout_secs,
    uacpi_u32 max_stack_depth,
    int *out_pic_status)
{
    uacpi_status pic_st;
    uacpi_status reg_st;
    uacpi_status init_st;

    uacpi_context_set_loop_timeout(loop_timeout_secs);
    uacpi_context_set_max_call_stack_depth(max_stack_depth);

    /*
     * Select the IOAPIC interrupt model (_PIC(1)) when present. uACPI maps
     * missing \_PIC (UACPI_STATUS_NOT_FOUND) to UACPI_STATUS_OK per ACPI spec.
     */
    pic_st = uacpi_set_interrupt_model(UACPI_INTERRUPT_MODEL_IOAPIC);
    if (out_pic_status != UACPI_NULL)
        *out_pic_status = (int)pic_st;

    /*
     * Our mediated SystemMemory handler replaced the default handler without
     * UACPI_ADDRESS_SPACE_HANDLER_DEFAULT, so run _REG for SystemMemory
     * OpRegions explicitly before device _STA/_INI evaluation.
     * Install the EmbeddedControl handler first so laptop _REG/_STA/_INI
     * methods accessing EC fields succeed during namespace initialization.
     */
    hues_ec_arm_from_channel();
    hues_ensure_ec_handler();
    reg_st = uacpi_reg_all_opregions(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_SYSTEM_MEMORY);
    (void)reg_st;
    if (g_hues_ec_handler_installed && !g_hues_ec_reg_done) {
        g_hues_ec_reg_done = 1;
        (void)uacpi_reg_all_opregions(
            uacpi_namespace_root(),
            UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER);
    }

    init_st = uacpi_namespace_initialize();
    return (int)init_st;
}

extern uacpi_status hues_uacpi_dispatch_sci(void);
extern int hues_uacpi_install_hotplug_notify(void);

/*
 * Evaluate _PTS(Arg0=5) the same way uACPI's eval_sleep_helper does, but never
 * make the failure fatal: a missing _PTS is normal and maps to OK (uACPI and
 * ACPICA do the same), and any other error is only logged so the kernel S5
 * fallback can still attempt power-off. Previously
 * uacpi_prepare_for_sleep_state() returned right after a failed _S5_ lookup and
 * skipped _PTS entirely on firmware with a degraded AML namespace load.
 */
static uacpi_status hues_eval_pts_s5(void)
{
    uacpi_object *arg;
    uacpi_object_array args;
    uacpi_status ret;

    arg = uacpi_create_object(UACPI_OBJECT_INTEGER);
    if (arg == UACPI_NULL)
        return UACPI_STATUS_OUT_OF_MEMORY;
    arg->integer = UACPI_SLEEP_STATE_S5;
    args.objects = &arg;
    args.count = 1;

    ret = uacpi_eval(uacpi_namespace_root(), "_PTS", &args, UACPI_NULL);
    if (ret == UACPI_STATUS_NOT_FOUND) {
        ret = UACPI_STATUS_OK;
    } else if (ret != UACPI_STATUS_OK) {
        uacpi_warn(
            "hues: _PTS(5) evaluation failed: %s (0x%x)\n",
            uacpi_status_to_string(ret),
            (unsigned)ret);
    }

    uacpi_object_unref(arg);
    return ret;
}

/* _SST(0) "sleep indicator off" for S5, matching uACPI eval_sst_for_state(). */
static void hues_eval_sst_zero(void)
{
    uacpi_object *arg;
    uacpi_object_array args;
    uacpi_status ret;

    arg = uacpi_create_object(UACPI_OBJECT_INTEGER);
    if (arg == UACPI_NULL)
        return;
    arg->integer = 0;
    args.objects = &arg;
    args.count = 1;

    ret = uacpi_eval(
        uacpi_namespace_get_predefined(UACPI_PREDEFINED_NAMESPACE_SI),
        "_SST",
        &args,
        UACPI_NULL);
    if (ret != UACPI_STATUS_OK && ret != UACPI_STATUS_NOT_FOUND) {
        uacpi_warn(
            "hues: _SST(0) evaluation failed: %s (0x%x)\n",
            uacpi_status_to_string(ret),
            (unsigned)ret);
    }

    uacpi_object_unref(arg);
}

uacpi_i64 hues_uacpi_namespace_phase(
    uacpi_u32 phase,
    uacpi_u32 loop_timeout_secs,
    uacpi_u32 max_stack_depth)
{
    if (phase == 0) {
        int st = hues_uacpi_load_namespace(loop_timeout_secs, max_stack_depth);
        return (uacpi_i64)(uacpi_i32)st;
    }
    if (phase == 1) {
        int pic_st = 0;
        int init_st = hues_uacpi_initialize_namespace(
            loop_timeout_secs, max_stack_depth, &pic_st);
        uacpi_u64 packed =
            (((uacpi_u64)(uacpi_u32)pic_st) << 32) | (uacpi_u64)(uacpi_u32)init_st;
        return (uacpi_i64)packed;
    }
    if (phase == 2) {
        return (uacpi_i64)(uacpi_i32)hues_uacpi_dispatch_sci();
    }
    if (phase == 3) {
        return (uacpi_i64)(uacpi_i32)hues_uacpi_install_hotplug_notify();
    }
    if (phase == 4) {
        uacpi_u8 avail = 0u;
        uacpi_u8 typa = 0u;
        uacpi_u8 typb = 0u;
        uacpi_u8 diag = 0u;
        uacpi_u8 status_code = 0u;
        uacpi_u8 cached_a = 0u;
        uacpi_u8 cached_b = 0u;

        uacpi_context_set_loop_timeout(loop_timeout_secs);
        uacpi_context_set_max_call_stack_depth(max_stack_depth);

        /*
         * Resolve the sleep types first (uACPI prepare_for_sleep_state order),
         * but never let a missing \_S5_ skip _PTS/_SST: firmware preparation is
         * independent of the namespace sleep-type lookup, and the kernel S5
         * fallback can still supply SLP_TYP from raw DSDT AML afterwards.
         */
        hues_probe_s5(&avail, &typa, &typb, &diag, &status_code);
        if (!avail && hues_cached_s5_values(&cached_a, &cached_b)) {
            typa = cached_a;
            typb = cached_b;
            avail = 1u;
        }

        (void)hues_eval_pts_s5();
        hues_eval_sst_zero();

        if (avail) {
            return (uacpi_i64)((1u << 16) | ((uacpi_u32)typb << 8) | (uacpi_u32)typa);
        }
        uacpi_warn(
            "hues: _S5_ unavailable for S5 transition (diag=%u status=0x%x)\n",
            (unsigned)diag,
            (unsigned)status_code);
        return 0;
    }
    return (uacpi_i64)(uacpi_i32)UACPI_STATUS_INVALID_ARGUMENT;
}

#define HUES_MAX_PCI_ROOTS 16
#define HUES_MAX_PCI_APERTURES 64
#define HUES_MAX_PCI_PRT_ENTRIES 256
#define HUES_APERTURE_KIND_IO 1
#define HUES_APERTURE_KIND_MMIO32 2
#define HUES_APERTURE_KIND_MMIO64 3
#define HUES_APERTURE_KIND_PREFETCH 4
#define HUES_APERTURE_FLAG_FIXED (1u << 1)

#define HUES_ROOT_FLAG_INTX_ROUTING (1u << 2)

#define HUES_PRT_SOURCE_DIRECT_GSI 1
#define HUES_PRT_SOURCE_LINK_DEVICE 2
#define HUES_PRT_SOURCE_UNRESOLVED_LINK 3

#define HUES_OSC_NOT_PRESENT 0
#define HUES_OSC_GRANTED 1
#define HUES_OSC_MASKED 2
#define HUES_OSC_FAILED 3

#define HUES_OSC_FLAG_QUERY (1u << 0)
#define HUES_OSC_ERR_FAILURE (1u << 1)
#define HUES_OSC_ERR_UNRECOGNIZED_UUID (1u << 2)
#define HUES_OSC_ERR_UNRECOGNIZED_REV (1u << 3)
#define HUES_OSC_ERR_MASKED (1u << 4)

#define HUES_OSC_SUPPORT_EXT_CFG (1u << 0)
#define HUES_OSC_SUPPORT_SEGMENT_GROUPS (1u << 3)
#define HUES_OSC_SUPPORT_MSI (1u << 4)

#define HUES_OSC_CTRL_HOTPLUG (1u << 0)
#define HUES_OSC_CTRL_PME (1u << 2)
#define HUES_OSC_CTRL_AER (1u << 3)
#define HUES_OSC_CTRL_CAPABILITY (1u << 4)

typedef struct HuesPciRootDesc {
    uacpi_u16 segment;
    uacpi_u8 start_bus;
    uacpi_u8 end_bus;
    uacpi_u8 has_bus_range;
    uacpi_u8 has_bbn;
    uacpi_u16 aperture_start;
    uacpi_u16 aperture_count;
    uacpi_u16 prt_start;
    uacpi_u16 prt_count;
    uacpi_u8 osc_status;
    uacpi_u8 _pad;
    uacpi_u32 flags;
    uacpi_u32 osc_support;
    uacpi_u32 osc_requested_control;
    uacpi_u32 osc_granted_control;
    uacpi_u32 osc_error_flags;
} HuesPciRootDesc;

typedef struct HuesPciApertureDesc {
    uacpi_u16 root_index;
    uacpi_u8 kind;
    uacpi_u8 _pad;
    uacpi_u32 flags;
    uacpi_u64 pci_base;
    uacpi_u64 cpu_base;
    uacpi_u64 len;
} HuesPciApertureDesc;

typedef struct HuesPciPrtEntryDesc {
    uacpi_u16 root_index;
    uacpi_u8 device;
    uacpi_u8 pin;
    uacpi_u32 gsi;
    uacpi_u8 source_kind;
    uacpi_u8 link_active;
    uacpi_u8 triggering;
    uacpi_u8 polarity;
} HuesPciPrtEntryDesc;

typedef struct HuesPciRootsOut {
    uacpi_u16 root_count;
    uacpi_u16 aperture_count;
    uacpi_u16 prt_count;
    uacpi_u16 _pad;
    HuesPciRootDesc roots[HUES_MAX_PCI_ROOTS];
    HuesPciApertureDesc apertures[HUES_MAX_PCI_APERTURES];
    HuesPciPrtEntryDesc prt_entries[HUES_MAX_PCI_PRT_ENTRIES];
} HuesPciRootsOut;

struct root_crs_ctx {
    HuesPciRootsOut *out;
    uacpi_u16 root_index;
    uacpi_status error;
};

static uacpi_status push_root_address(
    struct root_crs_ctx *ctx,
    const uacpi_resource_address_common *common,
    uacpi_u64 min,
    uacpi_u64 max,
    uacpi_u64 tra,
    uacpi_u64 len,
    uacpi_bool is_addr64)
{
    HuesPciRootDesc *root = &ctx->out->roots[ctx->root_index];
    uacpi_u64 cpu_base;
    uacpi_u32 flags = 0;
    uacpi_u8 kind;

    /* Only ResourceProducer descriptors define downstream root apertures. */
    if (common->direction != UACPI_PRODUCER)
        return UACPI_STATUS_OK;

    if (len == 0 && (common->type == UACPI_RANGE_IO || common->type == UACPI_RANGE_MEMORY))
        return UACPI_STATUS_OK;
    if (len == 0)
        return UACPI_STATUS_INVALID_ARGUMENT;
    if (min > UINT64_MAX - len)
        return UACPI_STATUS_INVALID_ARGUMENT;
    if (common->fixed_min_address == UACPI_ADDRESS_FIXED &&
        common->fixed_max_address == UACPI_ADDRESS_FIXED) {
        if (max < min || (max - min) != (len - 1))
            return UACPI_STATUS_INVALID_ARGUMENT;
        flags |= HUES_APERTURE_FLAG_FIXED;
    }

    if (common->type == UACPI_RANGE_BUS) {
        if (tra != 0 || min > 0xFFu || max > 0xFFu || max < min ||
            len > 256u || (max - min) != (len - 1)) {
            return UACPI_STATUS_INVALID_ARGUMENT;
        }
        if (root->has_bus_range)
            return UACPI_STATUS_INVALID_ARGUMENT;
        if (root->has_bbn && (uacpi_u8)min != root->start_bus)
            return UACPI_STATUS_INVALID_ARGUMENT;
        root->start_bus = (uacpi_u8)min;
        root->end_bus = (uacpi_u8)max;
        root->has_bus_range = 1;
        return UACPI_STATUS_OK;
    }

    if (common->type != UACPI_RANGE_IO && common->type != UACPI_RANGE_MEMORY)
        return UACPI_STATUS_OK;

    if (min > UINT64_MAX - tra)
        return UACPI_STATUS_INVALID_ARGUMENT;
    cpu_base = min + tra;
    if (cpu_base > UINT64_MAX - len)
        return UACPI_STATUS_INVALID_ARGUMENT;

    if (common->type == UACPI_RANGE_IO) {
        kind = HUES_APERTURE_KIND_IO;
    } else if (common->attribute.memory.caching == UACPI_PREFETCHABLE) {
        kind = HUES_APERTURE_KIND_PREFETCH;
    } else if (!is_addr64 && (min + len) <= 0x100000000ULL) {
        kind = HUES_APERTURE_KIND_MMIO32;
    } else if ((min + len) <= 0x100000000ULL && (cpu_base + len) <= 0x100000000ULL) {
        kind = HUES_APERTURE_KIND_MMIO32;
    } else {
        kind = HUES_APERTURE_KIND_MMIO64;
    }

    if (ctx->out->aperture_count >= HUES_MAX_PCI_APERTURES)
        return UACPI_STATUS_OUT_OF_MEMORY;

    HuesPciApertureDesc *ap = &ctx->out->apertures[ctx->out->aperture_count++];
    ap->root_index = ctx->root_index;
    ap->kind = kind;
    ap->_pad = 0;
    ap->flags = flags;
    ap->pci_base = min;
    ap->cpu_base = cpu_base;
    ap->len = len;
    root->aperture_count++;
    return UACPI_STATUS_OK;
}

static uacpi_iteration_decision on_root_crs(void *user, uacpi_resource *res)
{
    struct root_crs_ctx *ctx = (struct root_crs_ctx *)user;
    uacpi_status st = UACPI_STATUS_OK;

    switch (res->type) {
    case UACPI_RESOURCE_TYPE_ADDRESS16:
        st = push_root_address(
            ctx,
            &res->address16.common,
            res->address16.minimum,
            res->address16.maximum,
            res->address16.translation_offset,
            res->address16.address_length,
            UACPI_FALSE);
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS32:
        st = push_root_address(
            ctx,
            &res->address32.common,
            res->address32.minimum,
            res->address32.maximum,
            res->address32.translation_offset,
            res->address32.address_length,
            UACPI_FALSE);
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS64:
        st = push_root_address(
            ctx,
            &res->address64.common,
            res->address64.minimum,
            res->address64.maximum,
            res->address64.translation_offset,
            res->address64.address_length,
            UACPI_TRUE);
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS64_EXTENDED:
        st = push_root_address(
            ctx,
            &res->address64_extended.common,
            res->address64_extended.minimum,
            res->address64_extended.maximum,
            res->address64_extended.translation_offset,
            res->address64_extended.address_length,
            UACPI_TRUE);
        break;
    default:
        break;
    }

    if (st != UACPI_STATUS_OK) {
        ctx->error = st;
        return UACPI_ITERATION_DECISION_BREAK;
    }
    return UACPI_ITERATION_DECISION_CONTINUE;
}

struct link_crs_ctx {
    uacpi_u32 gsi;
    uacpi_u8 triggering;
    uacpi_u8 polarity;
    uacpi_bool found;
};

static uacpi_iteration_decision on_link_crs(void *user, uacpi_resource *res)
{
    struct link_crs_ctx *ctx = (struct link_crs_ctx *)user;
    if (res->type == UACPI_RESOURCE_TYPE_IRQ && res->irq.num_irqs > 0) {
        ctx->gsi = (uacpi_u32)res->irq.irqs[0];
        ctx->triggering = (res->irq.triggering == UACPI_TRIGGERING_LEVEL) ? 1 : 0;
        ctx->polarity = (res->irq.polarity == UACPI_POLARITY_ACTIVE_LOW) ? 1 : 0;
        ctx->found = UACPI_TRUE;
        return UACPI_ITERATION_DECISION_BREAK;
    }
    if (res->type == UACPI_RESOURCE_TYPE_EXTENDED_IRQ && res->extended_irq.num_irqs > 0) {
        ctx->gsi = res->extended_irq.irqs[0];
        ctx->triggering = (res->extended_irq.triggering == UACPI_TRIGGERING_LEVEL) ? 1 : 0;
        ctx->polarity = (res->extended_irq.polarity == UACPI_POLARITY_ACTIVE_LOW) ? 1 : 0;
        ctx->found = UACPI_TRUE;
        return UACPI_ITERATION_DECISION_BREAK;
    }
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static uacpi_status collect_root_prt(
    uacpi_namespace_node *node,
    HuesPciRootsOut *out,
    uacpi_u16 root_index)
{
    HuesPciRootDesc *root = &out->roots[root_index];
    uacpi_pci_routing_table *prt = UACPI_NULL;
    uacpi_status st;
    uacpi_size i;

    root->prt_start = out->prt_count;
    root->prt_count = 0;

    st = uacpi_get_pci_routing_table(node, &prt);
    if (st == UACPI_STATUS_NOT_FOUND)
        return UACPI_STATUS_OK;
    if (st != UACPI_STATUS_OK || prt == UACPI_NULL)
        return st;

    for (i = 0; i < prt->num_entries; ++i) {
        const uacpi_pci_routing_table_entry *src = &prt->entries[i];
        uacpi_u32 dev = (src->address >> 16) & 0x1Fu;
        HuesPciPrtEntryDesc *dst;

        if (src->pin >= 4) {
            uacpi_free_pci_routing_table(prt);
            return UACPI_STATUS_INVALID_ARGUMENT;
        }
        if (out->prt_count >= HUES_MAX_PCI_PRT_ENTRIES) {
            uacpi_free_pci_routing_table(prt);
            return UACPI_STATUS_OUT_OF_MEMORY;
        }
        dst = &out->prt_entries[out->prt_count++];
        uacpi_memzero(dst, sizeof(*dst));
        dst->root_index = root_index;
        dst->device = (uacpi_u8)dev;
        dst->pin = src->pin;

        if (src->source == UACPI_NULL) {
            dst->gsi = src->index;
            dst->source_kind = HUES_PRT_SOURCE_DIRECT_GSI;
            dst->link_active = 1;
            dst->triggering = 1;
            dst->polarity = 1;
        } else {
            uacpi_u32 sta = 0;
            uacpi_status sta_st = uacpi_eval_sta(src->source, &sta);
            struct link_crs_ctx lctx = {
                .gsi = 0,
                .triggering = 1,
                .polarity = 1,
                .found = UACPI_FALSE,
            };
            uacpi_status crs_st = UACPI_STATUS_NOT_FOUND;
            if (sta_st == UACPI_STATUS_OK && (sta & 0x01u) != 0u) {
                crs_st = uacpi_for_each_device_resource(
                    src->source, "_CRS", on_link_crs, &lctx);
                if (crs_st != UACPI_STATUS_OK && crs_st != UACPI_STATUS_NOT_FOUND) {
                    uacpi_free_pci_routing_table(prt);
                    return crs_st;
                }
            } else if (sta_st != UACPI_STATUS_OK && sta_st != UACPI_STATUS_NOT_FOUND) {
                uacpi_free_pci_routing_table(prt);
                return sta_st;
            }
            if ((sta & 0x03u) == 0x03u && lctx.found && lctx.gsi > 0u) {
                dst->gsi = lctx.gsi;
                dst->source_kind = HUES_PRT_SOURCE_LINK_DEVICE;
                dst->link_active = 1;
                dst->triggering = lctx.triggering;
                dst->polarity = lctx.polarity;
            } else {
                dst->gsi = 0;
                dst->source_kind = HUES_PRT_SOURCE_UNRESOLVED_LINK;
                dst->link_active = 0;
                dst->triggering = lctx.triggering;
                dst->polarity = lctx.polarity;
            }
        }
        root->prt_count++;
    }

    if (root->prt_count > 0)
        root->flags |= HUES_ROOT_FLAG_INTX_ROUTING;

    uacpi_free_pci_routing_table(prt);
    return UACPI_STATUS_OK;
}

static uacpi_status query_root_osc(
    uacpi_namespace_node *node,
    HuesPciRootDesc *root)
{
    /* PCI Express Host Bridge _OSC UUID: 33DB4D5B-1FF7-401C-9657-7441C03DD766 */
    static const uacpi_u8 pcie_osc_uuid[16] = {
        0x5B, 0x4D, 0xDB, 0x33, 0xF7, 0x1F, 0x1C, 0x40,
        0x96, 0x57, 0x74, 0x41, 0xC0, 0x3D, 0xD7, 0x66,
    };
    const uacpi_u32 support =
        HUES_OSC_SUPPORT_EXT_CFG | HUES_OSC_SUPPORT_SEGMENT_GROUPS | HUES_OSC_SUPPORT_MSI;
    const uacpi_u32 req_ctrl =
        HUES_OSC_CTRL_HOTPLUG | HUES_OSC_CTRL_PME | HUES_OSC_CTRL_AER | HUES_OSC_CTRL_CAPABILITY;
    uacpi_u8 cap_buf[12];
    uacpi_object *args_arr[4] = { UACPI_NULL, UACPI_NULL, UACPI_NULL, UACPI_NULL };
    uacpi_object_array args;
    uacpi_object *ret_obj = UACPI_NULL;
    uacpi_data_view ret_view;
    uacpi_status st;
    uacpi_u32 out_status;
    uacpi_u32 out_ctrl;

    /* Strictly Query mode (DWORD 0 bit 0 = 1): do not claim native control before Stage K. */
    cap_buf[0] = (uacpi_u8)(HUES_OSC_FLAG_QUERY & 0xFFu);
    cap_buf[1] = 0;
    cap_buf[2] = 0;
    cap_buf[3] = 0;
    cap_buf[4] = (uacpi_u8)(support & 0xFFu);
    cap_buf[5] = (uacpi_u8)((support >> 8) & 0xFFu);
    cap_buf[6] = (uacpi_u8)((support >> 16) & 0xFFu);
    cap_buf[7] = (uacpi_u8)((support >> 24) & 0xFFu);
    cap_buf[8] = (uacpi_u8)(req_ctrl & 0xFFu);
    cap_buf[9] = (uacpi_u8)((req_ctrl >> 8) & 0xFFu);
    cap_buf[10] = (uacpi_u8)((req_ctrl >> 16) & 0xFFu);
    cap_buf[11] = (uacpi_u8)((req_ctrl >> 24) & 0xFFu);

    args_arr[0] = uacpi_object_create_buffer((uacpi_data_view){ .const_bytes = pcie_osc_uuid, .length = 16 });
    args_arr[1] = uacpi_object_create_integer(1);
    args_arr[2] = uacpi_object_create_integer(3);
    args_arr[3] = uacpi_object_create_buffer((uacpi_data_view){ .const_bytes = cap_buf, .length = 12 });
    if (!args_arr[0] || !args_arr[1] || !args_arr[2] || !args_arr[3]) {
        st = UACPI_STATUS_OUT_OF_MEMORY;
        goto cleanup;
    }

    args.objects = args_arr;
    args.count = 4;
    st = uacpi_eval_buffer(node, "_OSC", &args, &ret_obj);
    if (st == UACPI_STATUS_NOT_FOUND) {
        root->osc_status = HUES_OSC_NOT_PRESENT;
        root->osc_support = 0;
        root->osc_requested_control = 0;
        root->osc_granted_control = 0;
        root->osc_error_flags = 0;
        st = UACPI_STATUS_OK;
        goto cleanup;
    }

    root->osc_support = support;
    root->osc_requested_control = req_ctrl;

    if (st != UACPI_STATUS_OK || ret_obj == UACPI_NULL) {
        root->osc_status = HUES_OSC_FAILED;
        root->osc_granted_control = 0;
        root->osc_error_flags = HUES_OSC_ERR_FAILURE;
        goto cleanup;
    }

    if (uacpi_object_get_buffer(ret_obj, &ret_view) != UACPI_STATUS_OK ||
        ret_view.length < 12 || ret_view.const_bytes == UACPI_NULL) {
        root->osc_status = HUES_OSC_FAILED;
        root->osc_granted_control = 0;
        root->osc_error_flags = HUES_OSC_ERR_FAILURE;
        goto cleanup;
    }

    out_status = (uacpi_u32)ret_view.const_bytes[0]
        | ((uacpi_u32)ret_view.const_bytes[1] << 8)
        | ((uacpi_u32)ret_view.const_bytes[2] << 16)
        | ((uacpi_u32)ret_view.const_bytes[3] << 24);
    out_ctrl = (uacpi_u32)ret_view.const_bytes[8]
        | ((uacpi_u32)ret_view.const_bytes[9] << 8)
        | ((uacpi_u32)ret_view.const_bytes[10] << 16)
        | ((uacpi_u32)ret_view.const_bytes[11] << 24);

    root->osc_granted_control = out_ctrl;
    root->osc_error_flags = out_status & ~HUES_OSC_FLAG_QUERY;

    if ((out_status & (HUES_OSC_ERR_FAILURE | HUES_OSC_ERR_UNRECOGNIZED_UUID | HUES_OSC_ERR_UNRECOGNIZED_REV)) != 0u) {
        root->osc_status = HUES_OSC_FAILED;
    } else if ((out_status & HUES_OSC_ERR_MASKED) != 0u || (out_ctrl & req_ctrl) != req_ctrl) {
        root->osc_status = HUES_OSC_MASKED;
    } else {
        root->osc_status = HUES_OSC_GRANTED;
    }

cleanup:
    if (ret_obj != UACPI_NULL)
        uacpi_object_unref(ret_obj);
    for (uacpi_size idx = 0; idx < 4; ++idx) {
        if (args_arr[idx] != UACPI_NULL)
            uacpi_object_unref(args_arr[idx]);
    }
    return st;
}

struct roots_find_ctx {
    HuesPciRootsOut *out;
    uacpi_status error;
};

static uacpi_iteration_decision on_pci_root(
    void *user, uacpi_namespace_node *node, uacpi_u32 depth)
{
    struct roots_find_ctx *fctx = (struct roots_find_ctx *)user;
    (void)depth;

    if (fctx->out->root_count >= HUES_MAX_PCI_ROOTS) {
        fctx->error = UACPI_STATUS_OUT_OF_MEMORY;
        return UACPI_ITERATION_DECISION_BREAK;
    }

    uacpi_u16 root_idx = fctx->out->root_count;
    HuesPciRootDesc *root = &fctx->out->roots[root_idx];
    uacpi_memzero(root, sizeof(*root));
    root->aperture_start = fctx->out->aperture_count;
    root->prt_start = fctx->out->prt_count;

    uacpi_u64 seg = 0;
    uacpi_status st = uacpi_eval_simple_integer(node, "_SEG", &seg);
    if (st == UACPI_STATUS_NOT_FOUND) {
        seg = 0;
    } else if (st != UACPI_STATUS_OK || seg > 0xFFFFu) {
        fctx->error = (st != UACPI_STATUS_OK) ? st : UACPI_STATUS_INVALID_ARGUMENT;
        return UACPI_ITERATION_DECISION_BREAK;
    }
    root->segment = (uacpi_u16)seg;

    uacpi_u64 bbn = 0;
    st = uacpi_eval_simple_integer(node, "_BBN", &bbn);
    if (st == UACPI_STATUS_NOT_FOUND) {
        root->has_bbn = 0;
        root->start_bus = 0;
        root->end_bus = 0;
    } else if (st != UACPI_STATUS_OK || bbn > 0xFFu) {
        fctx->error = (st != UACPI_STATUS_OK) ? st : UACPI_STATUS_INVALID_ARGUMENT;
        return UACPI_ITERATION_DECISION_BREAK;
    } else {
        root->has_bbn = 1;
        root->start_bus = (uacpi_u8)bbn;
        root->end_bus = (uacpi_u8)bbn;
    }

    struct root_crs_ctx cctx = {
        .out = fctx->out,
        .root_index = root_idx,
        .error = UACPI_STATUS_OK,
    };
    st = uacpi_for_each_device_resource(node, "_CRS", on_root_crs, &cctx);
    if (st != UACPI_STATUS_OK) {
        fctx->error = st;
        return UACPI_ITERATION_DECISION_BREAK;
    }
    if (cctx.error != UACPI_STATUS_OK) {
        fctx->error = cctx.error;
        return UACPI_ITERATION_DECISION_BREAK;
    }

    st = collect_root_prt(node, fctx->out, root_idx);
    if (st != UACPI_STATUS_OK) {
        fctx->error = st;
        return UACPI_ITERATION_DECISION_BREAK;
    }

    st = query_root_osc(node, root);
    if (st != UACPI_STATUS_OK) {
        fctx->error = st;
        return UACPI_ITERATION_DECISION_BREAK;
    }

    fctx->out->root_count++;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

struct hues_root_walk_diag {
    uacpi_u32 hid_matched;
    uacpi_u32 sta_err;
    uacpi_u32 sta_zero;
    uacpi_u32 sta_nonzero;
};

/*
 * Re-walk devices without the silent _STA gate of find_one_device so an
 * EmptyRoots result can say WHY no bridge was visible: HID present but
 * _STA errored (0xFFFF sentinel -> Rust code 19), _STA reports absent
 * (0xFFFE -> code 20). No HID at all keeps root_count 0 (code 16).
 */
static uacpi_iteration_decision hues_diag_root_visit(
    void *user, uacpi_namespace_node *node, uacpi_u32 depth)
{
    struct hues_root_walk_diag *diag = (struct hues_root_walk_diag *)user;
    static const uacpi_char *const root_hids[] = {
        "PNP0A08",
        "PNP0A03",
        UACPI_NULL,
    };
    uacpi_u32 sta = 0;
    uacpi_status ret;

    (void)depth;
    if (!uacpi_device_matches_pnp_id(node, root_hids))
        return UACPI_ITERATION_DECISION_CONTINUE;

    diag->hid_matched++;
    ret = uacpi_eval_sta(node, &sta);
    if (ret != UACPI_STATUS_OK)
        diag->sta_err++;
    else if (sta == 0)
        diag->sta_zero++;
    else
        diag->sta_nonzero++;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

int hues_uacpi_collect_pci_roots(HuesPciRootsOut *out)
{
    static const uacpi_char *const root_hids[] = {
        "PNP0A08",
        "PNP0A03",
        UACPI_NULL,
    };
    struct roots_find_ctx fctx;
    uacpi_status st;

    if (out == UACPI_NULL)
        return (int)UACPI_STATUS_INVALID_ARGUMENT;

    uacpi_memzero(out, sizeof(*out));
    fctx.out = out;
    fctx.error = UACPI_STATUS_OK;

    st = uacpi_find_devices_at(uacpi_namespace_root(), root_hids, on_pci_root, &fctx);
    if (st != UACPI_STATUS_OK)
        return (int)st;
    if (fctx.error != UACPI_STATUS_OK)
        return (int)fctx.error;
    if (out->root_count == 0) {
        struct hues_root_walk_diag diag = { 0, 0, 0, 0 };
        uacpi_u64 osys = 0;
        uacpi_status osys_st;
        uacpi_u32 osi_latest;

        (void)uacpi_namespace_for_each_child(
            uacpi_namespace_root(), hues_diag_root_visit, UACPI_NULL,
            UACPI_OBJECT_DEVICE_BIT, UACPI_MAX_DEPTH_ANY, &diag);
        osys_st = uacpi_eval_simple_integer(
            uacpi_namespace_root(), "OSYS", &osys);
        osi_latest = (uacpi_u32)uacpi_latest_queried_vendor_interface();
        uacpi_info(
            "hues: pci root walk: hid=%u sta_err=%u sta_zero=%u "
            "sta_nonzero=%u osys=%u osys_eval=%u osi_latest=%u",
            diag.hid_matched, diag.sta_err, diag.sta_zero,
            diag.sta_nonzero, (uacpi_u32)osys, (uacpi_u32)osys_st,
            osi_latest);
        if (diag.hid_matched > 0 && diag.sta_err > 0)
            out->root_count = 0xFFFFu;
        else if (diag.hid_matched > 0 && diag.sta_zero > 0)
            out->root_count = 0xFFFEu;
    }
    return (int)UACPI_STATUS_OK;
}

struct hues_hotplug_bus_ctx {
    uacpi_u8 found;
    uacpi_u8 start_bus;
    uacpi_u8 end_bus;
};

static uacpi_iteration_decision hues_hotplug_bus_resource(
    void *user, uacpi_resource *res)
{
    struct hues_hotplug_bus_ctx *ctx =
        (struct hues_hotplug_bus_ctx *)user;
    const uacpi_resource_address_common *common = UACPI_NULL;
    uacpi_u64 minimum = 0;
    uacpi_u64 maximum = 0;
    uacpi_u64 translation = 0;
    uacpi_u64 length = 0;

    switch (res->type) {
    case UACPI_RESOURCE_TYPE_ADDRESS16:
        common = &res->address16.common;
        minimum = res->address16.minimum;
        maximum = res->address16.maximum;
        translation = res->address16.translation_offset;
        length = res->address16.address_length;
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS32:
        common = &res->address32.common;
        minimum = res->address32.minimum;
        maximum = res->address32.maximum;
        translation = res->address32.translation_offset;
        length = res->address32.address_length;
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS64:
        common = &res->address64.common;
        minimum = res->address64.minimum;
        maximum = res->address64.maximum;
        translation = res->address64.translation_offset;
        length = res->address64.address_length;
        break;
    case UACPI_RESOURCE_TYPE_ADDRESS64_EXTENDED:
        common = &res->address64_extended.common;
        minimum = res->address64_extended.minimum;
        maximum = res->address64_extended.maximum;
        translation = res->address64_extended.translation_offset;
        length = res->address64_extended.address_length;
        break;
    default:
        return UACPI_ITERATION_DECISION_CONTINUE;
    }

    if (common->direction != UACPI_PRODUCER || common->type != UACPI_RANGE_BUS
        || translation != 0 || length == 0 || minimum > maximum
        || minimum > 0xFFu || maximum > 0xFFu
        || (maximum - minimum) != (length - 1))
        return UACPI_ITERATION_DECISION_CONTINUE;

    if (ctx->found == 0) {
        ctx->start_bus = (uacpi_u8)minimum;
        ctx->end_bus = (uacpi_u8)maximum;
    }
    if (ctx->found != 0xFFu)
        ctx->found++;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static int hues_hotplug_node_has_bus_range(uacpi_namespace_node *node)
{
    struct hues_hotplug_bus_ctx ctx = { 0, 0, 0 };
    uacpi_status st = uacpi_for_each_device_resource(
        node, "_CRS", hues_hotplug_bus_resource, &ctx);
    return st == UACPI_STATUS_OK && ctx.found == 1;
}

static int hues_hotplug_is_root(uacpi_namespace_node *node)
{
    static const uacpi_char *const root_hids[] = {
        "PNP0A08",
        "PNP0A03",
        UACPI_NULL,
    };
    return uacpi_device_matches_pnp_id(node, root_hids) == UACPI_TRUE;
}

/*
 * Resolve the notification node to a canonical PCI identity before Rust sees
 * it.  ACPI namespace nodes without _ADR are walked upwards; this handles the
 * common slot/device wrapper layout while still rejecting a notification that
 * is not below a validated PCI root bridge.
 */
int hues_uacpi_map_hotplug_node(
    uacpi_namespace_node *node, HuesHotplugTarget *out_target)
{
    uacpi_namespace_node *cursor = node;
    uacpi_namespace_node *target_node = UACPI_NULL;
    uacpi_namespace_node *root_node = UACPI_NULL;
    uacpi_u64 target_adr = 0;
    uacpi_u64 segment = 0;
    uacpi_u64 bbn = 0;
    uacpi_status st;
    uacpi_namespace_node_info *info = UACPI_NULL;

    if (node == UACPI_NULL || out_target == UACPI_NULL)
        return (int)UACPI_STATUS_INVALID_ARGUMENT;
    uacpi_memzero(out_target, sizeof(*out_target));

    while (cursor != UACPI_NULL && cursor != uacpi_namespace_root()) {
        if (hues_hotplug_is_root(cursor)) {
            root_node = cursor;
            break;
        }
        st = uacpi_get_namespace_node_info(cursor, &info);
        if (st == UACPI_STATUS_OK && info != UACPI_NULL) {
            if (target_node == UACPI_NULL
                && (info->flags & UACPI_NS_NODE_INFO_HAS_ADR) != 0) {
                target_node = cursor;
                target_adr = info->adr;
            }
            uacpi_free_namespace_node_info(info);
            info = UACPI_NULL;
        }
        cursor = uacpi_namespace_node_parent(cursor);
    }

    if (root_node == UACPI_NULL)
        return (int)UACPI_STATUS_NOT_FOUND;

    st = uacpi_eval_simple_integer(root_node, "_SEG", &segment);
    if (st == UACPI_STATUS_NOT_FOUND)
        segment = 0;
    else if (st != UACPI_STATUS_OK || segment > 0xFFFFu)
        return (int)(st == UACPI_STATUS_OK ? UACPI_STATUS_INVALID_ARGUMENT : st);

    st = uacpi_eval_simple_integer(root_node, "_BBN", &bbn);
    if (st != UACPI_STATUS_OK || bbn > 0xFFu)
        return (int)(st == UACPI_STATUS_OK ? UACPI_STATUS_INVALID_ARGUMENT : st);

    out_target->root_segment = (uacpi_u16)segment;
    out_target->root_start_bus = (uacpi_u8)bbn;
    out_target->root_end_bus = (uacpi_u8)bbn;
    {
        struct hues_hotplug_bus_ctx bus_ctx = { 0, 0, 0 };
        st = uacpi_for_each_device_resource(
            root_node, "_CRS", hues_hotplug_bus_resource, &bus_ctx);
        if (st != UACPI_STATUS_OK || bus_ctx.found != 1)
            return (int)(st == UACPI_STATUS_OK ? UACPI_STATUS_NOT_FOUND : st);
        if (bus_ctx.start_bus != (uacpi_u8)bbn)
            return (int)UACPI_STATUS_INVALID_ARGUMENT;
        out_target->root_start_bus = bus_ctx.start_bus;
        out_target->root_end_bus = bus_ctx.end_bus;
    }

    if (target_node == UACPI_NULL) {
        out_target->kind = HUES_HOTPLUG_TARGET_ROOT;
    } else {
        uacpi_u64 device = (target_adr >> 16) & 0xFFFFu;
        uacpi_u64 function = target_adr & 0xFFFFu;
        int target_is_bridge;
        uacpi_u8 target_bus = out_target->root_start_bus;
        uacpi_namespace_node *parent;
        if (target_adr > 0xFFFFFFFFu || device > 31u || function > 7u)
            return (int)UACPI_STATUS_INVALID_ARGUMENT;
        target_is_bridge = hues_hotplug_node_has_bus_range(target_node);
        /* A bridge's own BDF is on its parent's bus.  An endpoint's BDF is
         * on the nearest ancestor bridge's secondary bus. */
        parent = uacpi_namespace_node_parent(target_node);
        while (parent != UACPI_NULL && parent != root_node) {
            struct hues_hotplug_bus_ctx parent_bus = { 0, 0, 0 };
            st = uacpi_for_each_device_resource(
                parent, "_CRS", hues_hotplug_bus_resource, &parent_bus);
            if (st != UACPI_STATUS_OK && st != UACPI_STATUS_NOT_FOUND)
                return (int)st;
            if (parent_bus.found) {
                target_bus = parent_bus.start_bus;
                break;
            }
            parent = uacpi_namespace_node_parent(parent);
        }
        out_target->kind = target_is_bridge
            ? HUES_HOTPLUG_TARGET_BRIDGE
            : HUES_HOTPLUG_TARGET_FUNCTION;
        out_target->bus = target_bus;
        out_target->device = (uacpi_u8)device;
        out_target->function = (uacpi_u8)function;
    }
    out_target->segment = (uacpi_u16)segment;
    out_target->valid = 1;
    return (int)UACPI_STATUS_OK;
}

#ifdef HUESOS_UACPI_RUST_LOG
struct HuesLogLine {
    uacpi_u32 level;
    uacpi_u8 len;
    uacpi_u8 bytes[251];
};

extern void hues_uacpi_log(struct HuesLogLine line);

void uacpi_kernel_log(uacpi_log_level level, const uacpi_char *message)
{
    struct HuesLogLine line;
    uacpi_size idx = 0;

    line.level = (uacpi_u32)level;
    for (idx = 0; idx < sizeof(line.bytes); ++idx)
        line.bytes[idx] = 0;

    if (message != UACPI_NULL) {
        idx = 0;
        while (idx < sizeof(line.bytes) && message[idx] != '\0') {
            line.bytes[idx] = (uacpi_u8)message[idx];
            idx++;
        }
        while (idx > 0 && (line.bytes[idx - 1] == '\n' || line.bytes[idx - 1] == '\r'))
            idx--;
        line.len = (uacpi_u8)idx;
    } else {
        line.len = 0;
    }
    hues_uacpi_log(line);
}
#endif

#define HUES_MAX_BATTERIES 4
#define HUES_MAX_THERMALS 8
#define HUES_EC_STS_OBF (1u << 0)
#define HUES_EC_STS_IBF (1u << 1)
#define HUES_EC_CMD_READ 0x80u
#define HUES_EC_CMD_WRITE 0x81u
#define HUES_EC_POLL_BUDGET 2048u

/* Per-battery diagnostic bits (HuesBatteryRaw::diag): which AML data came
 * back successfully. The battery record is reported optimistically even
 * when some of these are clear — see hues_bat_cb(). */
#define HUES_BAT_DIAG_STA_OK (1u << 0)
#define HUES_BAT_DIAG_STA_PRESENT (1u << 1)
#define HUES_BAT_DIAG_INFO_OK (1u << 2)
#define HUES_BAT_DIAG_BST_OK (1u << 3)
#define HUES_BAT_DIAG_STA_BIT0 (1u << 4)

/* Per-AC-adapter diagnostic bit (HuesPowerOut::ac_diag). */
#define HUES_AC_DIAG_PSR_OK (1u << 0)

struct HuesBatteryRaw {
    uacpi_u8 present;
    uacpi_u8 state;
    uacpi_u8 power_unit;
    uacpi_u8 diag;
    uacpi_u32 design_capacity;
    uacpi_u32 full_charge_capacity;
    uacpi_u32 remaining_capacity;
    uacpi_u32 present_rate;
    uacpi_u32 design_voltage;
    uacpi_u32 present_voltage;
    uacpi_u8 name[8];
    uacpi_u8 model[24];
    uacpi_u8 oem[16];
};

/* Per-thermal-zone valid bits (HuesThermalRaw::flags). A zone is reported
 * even when some of these are clear — temps are then shown as unknown. */
#define HUES_TZ_FLAG_TEMP_VALID (1u << 0)
#define HUES_TZ_FLAG_CRIT_VALID (1u << 1)
#define HUES_TZ_FLAG_HOT_VALID (1u << 2)
#define HUES_TZ_FLAG_PSV_VALID (1u << 3)

struct HuesThermalRaw {
    uacpi_i32 temp_mc;
    uacpi_i32 crit_mc;
    uacpi_i32 hot_mc;
    uacpi_i32 psv_mc;
    uacpi_u8 flags;
    uacpi_u8 _pad;
    uacpi_u16 _pad2;
    uacpi_u8 label[12];
};

#define HUES_S5_DIAG_UNKNOWN      0u
#define HUES_S5_DIAG_OK           1u
#define HUES_S5_DIAG_NOT_FOUND    2u
#define HUES_S5_DIAG_EVAL_ERROR   3u
#define HUES_S5_DIAG_BAD_PACKAGE  4u

static uacpi_u8 hues_encode_status_u8(uacpi_status st)
{
    uacpi_u32 raw = (uacpi_u32)st;
    if (raw <= 0x7Fu)
        return (uacpi_u8)raw;
    if ((raw & 0xFFFFFFF0u) == 0x0EFF0000u)
        return (uacpi_u8)(0x80u | (raw & 0x0Fu));
    return 0xFFu;
}

struct HuesPowerOut {
    uacpi_u8 ac_present;
    uacpi_u8 ac_online;
    uacpi_u8 s5_available;
    uacpi_u8 s5_slp_typa;
    uacpi_u8 s5_slp_typb;
    uacpi_u8 reset_reg_available;
    uacpi_u8 ec_active;
    uacpi_u8 battery_count;
    uacpi_u8 thermal_count;
    uacpi_u8 s5_diag;
    uacpi_u8 s5_status_code;
    uacpi_u8 ac_diag;
    uacpi_u8 _pad[4];
    struct HuesBatteryRaw batteries[HUES_MAX_BATTERIES];
    struct HuesThermalRaw thermals[HUES_MAX_THERMALS];
};


/* Userspace EC driver channel (uacpi-runtime/src/ec_host.rs): 0 on
 * success, -1 when no driver channel is installed. */
extern int hues_ec_host_read_byte(uacpi_u8 addr, uacpi_u8 *out_val);
extern int hues_ec_host_write_byte(uacpi_u8 addr, uacpi_u8 val);
/* Rust-side channel-online flag (ec_host.rs), polled from C. */
extern int hues_ec_host_channel_is_online(void);

void hues_ec_reset_state(void)
{
    if (g_hues_ec_data_io != UACPI_NULL) {
        uacpi_kernel_io_unmap(g_hues_ec_data_io);
        g_hues_ec_data_io = UACPI_NULL;
    }
    if (g_hues_ec_cmd_io != UACPI_NULL) {
        uacpi_kernel_io_unmap(g_hues_ec_cmd_io);
        g_hues_ec_cmd_io = UACPI_NULL;
    }
    g_hues_ec_installed = 0;
    g_hues_ec_hw_present = 0;
    g_hues_ec_handler_installed = 0;
    g_hues_ec_reg_done = 0;
    g_hues_ec_armed_logged = 0;
    g_hues_ec_read_failures = 0;
}

static int hues_ec_wait_ibf_clear(void)
{
    uacpi_u32 i;
    for (i = 0; i < HUES_EC_POLL_BUDGET; ++i) {
        uacpi_u8 sts = 0xFFu;
        if (uacpi_kernel_io_read8(g_hues_ec_cmd_io, 0, &sts) != UACPI_STATUS_OK)
            return -1;
        if (sts == 0xFFu)
            return -1;
        if ((sts & HUES_EC_STS_IBF) == 0)
            return 0;
        uacpi_kernel_stall(10);
    }
    return -1;
}

static int hues_ec_wait_obf_set(uacpi_u8 *out_byte)
{
    uacpi_u32 i;
    for (i = 0; i < HUES_EC_POLL_BUDGET; ++i) {
        uacpi_u8 sts = 0xFFu;
        if (uacpi_kernel_io_read8(g_hues_ec_cmd_io, 0, &sts) != UACPI_STATUS_OK)
            return -1;
        if (sts == 0xFFu)
            return -1;
        if ((sts & HUES_EC_STS_OBF) != 0) {
            if (uacpi_kernel_io_read8(g_hues_ec_data_io, 0, out_byte) != UACPI_STATUS_OK)
                return -1;
            return 0;
        }
        uacpi_kernel_stall(10);
    }
    return -1;
}

/* Log EC read failures without flooding the console: the first eight and
 * every 256th are reported. Silent zero-filling of failed reads is what
 * previously turned a missing EC channel into "battery not present". */
static void hues_ec_log_read_failure(uacpi_u8 addr)
{
    g_hues_ec_read_failures++;
    if (g_hues_ec_read_failures <= 8u || (g_hues_ec_read_failures & 0xFFu) == 0u) {
        uacpi_warn(
            "hues: EC cell read failed (addr=0x%02x, %u failures so far)\n",
            (unsigned)addr,
            (unsigned)g_hues_ec_read_failures);
    }
}

static int hues_ec_read_byte(uacpi_u8 addr, uacpi_u8 *out_val)
{
    if (hues_ec_host_read_byte(addr, out_val) == 0)
        return 0;
    if (!g_hues_ec_hw_present) {
        hues_ec_log_read_failure(addr);
        return -1;
    }
    if (hues_ec_wait_ibf_clear() != 0)
        return -1;
    if (uacpi_kernel_io_write8(g_hues_ec_cmd_io, 0, HUES_EC_CMD_READ) != UACPI_STATUS_OK)
        return -1;
    if (hues_ec_wait_ibf_clear() != 0)
        return -1;
    if (uacpi_kernel_io_write8(g_hues_ec_data_io, 0, addr) != UACPI_STATUS_OK)
        return -1;
    return hues_ec_wait_obf_set(out_val);
}

static int hues_ec_write_byte(uacpi_u8 addr, uacpi_u8 val)
{
    if (hues_ec_host_write_byte(addr, val) == 0)
        return 0;
    if (!g_hues_ec_hw_present)
        return -1;
    if (hues_ec_wait_ibf_clear() != 0)
        return -1;
    if (uacpi_kernel_io_write8(g_hues_ec_cmd_io, 0, HUES_EC_CMD_WRITE) != UACPI_STATUS_OK)
        return -1;
    if (hues_ec_wait_ibf_clear() != 0)
        return -1;
    if (uacpi_kernel_io_write8(g_hues_ec_data_io, 0, addr) != UACPI_STATUS_OK)
        return -1;
    if (hues_ec_wait_ibf_clear() != 0)
        return -1;
    if (uacpi_kernel_io_write8(g_hues_ec_data_io, 0, val) != UACPI_STATUS_OK)
        return -1;
    return hues_ec_wait_ibf_clear();
}

static uacpi_status hues_ec_region_handler(
    uacpi_region_op op,
    uacpi_handle op_data)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH: {
        uacpi_region_attach_data *data = (uacpi_region_attach_data *)op_data;
        data->out_region_context = UACPI_NULL;
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_DETACH:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *data = (uacpi_region_rw_data *)op_data;
        uacpi_u64 acc = 0;
        uacpi_u8 i;
        if (data->byte_width == 0 || data->byte_width > 8)
            return UACPI_STATUS_INVALID_ARGUMENT;
        for (i = 0; i < data->byte_width; ++i) {
            uacpi_u8 b = 0;
            uacpi_u64 reg = data->address + i;
            if (reg > 0xFFu) {
                hues_ec_log_read_failure((uacpi_u8)(reg & 0xFFu));
                return UACPI_STATUS_HARDWARE_TIMEOUT;
            }
            if (hues_ec_read_byte((uacpi_u8)reg, &b) != 0)
                return UACPI_STATUS_HARDWARE_TIMEOUT;
            acc |= ((uacpi_u64)b) << (i * 8u);
        }
        data->value = acc;
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_WRITE: {
        uacpi_region_rw_data *data = (uacpi_region_rw_data *)op_data;
        uacpi_u8 i;
        if (data->byte_width == 0 || data->byte_width > 8)
            return UACPI_STATUS_INVALID_ARGUMENT;
        for (i = 0; i < data->byte_width; ++i) {
            uacpi_u64 reg = data->address + i;
            uacpi_u8 b = (uacpi_u8)((data->value >> (i * 8u)) & 0xFFu);
            if (reg <= 0xFFu)
                (void)hues_ec_write_byte((uacpi_u8)reg, b);
        }
        return UACPI_STATUS_OK;
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static void hues_ensure_ec_handler(void)
{
    uacpi_io_addr data_port = 0x62u;
    uacpi_io_addr cmd_port = 0x66u;
    uacpi_table ecdt_tbl;

    if (g_hues_ec_installed)
        return;
    g_hues_ec_installed = 1;

    if (uacpi_table_find_by_signature("ECDT", &ecdt_tbl) == UACPI_STATUS_OK) {
        const struct acpi_ecdt *ecdt = (const struct acpi_ecdt *)ecdt_tbl.ptr;
        if (ecdt != UACPI_NULL && ecdt->hdr.length >= sizeof(struct acpi_ecdt)) {
            if (ecdt->ec_control.address_space_id == UACPI_ADDRESS_SPACE_SYSTEM_IO
                && ecdt->ec_data.address_space_id == UACPI_ADDRESS_SPACE_SYSTEM_IO
                && ecdt->ec_control.address != 0
                && ecdt->ec_data.address != 0) {
                cmd_port = (uacpi_io_addr)ecdt->ec_control.address;
                data_port = (uacpi_io_addr)ecdt->ec_data.address;
            }
        }
        (void)uacpi_table_unref(&ecdt_tbl);
    }

    {
        uacpi_u8 probe = 0;
        if (hues_ec_host_read_byte(0x00u, &probe) == 0)
            g_hues_ec_hw_present = 1;
    }
    if (!g_hues_ec_hw_present
        && uacpi_kernel_io_map(data_port, 1, &g_hues_ec_data_io) == UACPI_STATUS_OK
        && uacpi_kernel_io_map(cmd_port, 1, &g_hues_ec_cmd_io) == UACPI_STATUS_OK) {
        uacpi_u8 sts = 0xFFu;
        if (uacpi_kernel_io_read8(g_hues_ec_cmd_io, 0, &sts) == UACPI_STATUS_OK
            && sts != 0xFFu) {
            g_hues_ec_hw_present = 1;
        }
    }

    /*
     * Install the EmbeddedControl handler unconditionally. The ec-host
     * driver channel can arrive after namespace initialization: init mints
     * it only after DriverManager has already launched acpi-manager, and on
     * real hardware driver-host-ec needs noticeably longer to probe the EC
     * than the QEMU simulator. Gating installation on the direct-port
     * probe left real hardware with no handler at all — every AML EC access
     * failed and the native DSDT battery methods (_STA/_BIF/_BST) never
     * ran. The handler's read path prefers the driver channel whenever it
     * is installed, so installing early is harmless: reads fail honestly
     * until the channel is online.
     */
    if (uacpi_install_address_space_handler(
            uacpi_namespace_root(),
            UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER,
            hues_ec_region_handler,
            UACPI_NULL) == UACPI_STATUS_OK) {
        g_hues_ec_handler_installed = 1;
        if (g_hues_ec_hw_present && !g_hues_ec_reg_done) {
            g_hues_ec_reg_done = 1;
            (void)uacpi_reg_all_opregions(
                uacpi_namespace_root(),
                UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER);
        }
        uacpi_info("hues: EmbeddedControl region handler installed\n");
    }
}

/*
 * Arm the EmbeddedControl region through the driver channel. Called on
 * every power collection (acpi-manager refreshes HPWR on each heartbeat)
 * and once during namespace initialization, so whenever the channel comes
 * online — before or after namespace init — the region is armed and _REG
 * for EmbeddedControl is (re-)run at the first moment EC accesses can
 * actually succeed. An earlier _REG attempt during namespace init can
 * fail on real hardware because the EC is still unreachable then, which
 * is why the first channel-armed moment always re-runs it.
 */
static void hues_ec_arm_from_channel(void)
{
    if (!hues_ec_host_channel_is_online())
        return;
    g_hues_ec_hw_present = 1;
    hues_ensure_ec_handler();
    if (!g_hues_ec_handler_installed)
        return;
    if (!g_hues_ec_armed_logged) {
        g_hues_ec_reg_done = 1;
        (void)uacpi_reg_all_opregions(
            uacpi_namespace_root(),
            UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER);
        g_hues_ec_armed_logged = 1;
        /* NOTE: must not contain "EmbeddedControl" or "no handler" —
         * broker.rs scans log text for those words to detect genuinely
         * unsupported OpRegions. */
        uacpi_info("hues: ec-host: EC region armed via driver channel\n");
    }
}

static void hues_copy_obj_ascii(uacpi_object *obj, uacpi_u8 *dst, uacpi_size cap)
{
    uacpi_data_view view;
    uacpi_size i;
    for (i = 0; i < cap; ++i)
        dst[i] = 0;
    if (obj == UACPI_NULL || cap == 0)
        return;
    if (uacpi_object_get_string_or_buffer(obj, &view) != UACPI_STATUS_OK)
        return;
    if (view.const_bytes == UACPI_NULL)
        return;
    for (i = 0; i < view.length && i < cap; ++i) {
        uacpi_u8 c = view.const_bytes[i];
        if (c == 0)
            break;
        dst[i] = (c >= 0x20u && c <= 0x7Eu) ? c : (uacpi_u8)'?';
    }
}

static uacpi_u32 hues_clamp_u32(uacpi_u64 val)
{
    if (val >= 0x7FFFFFFFu)
        return 0u;
    return (uacpi_u32)val;
}

static int hues_eval_dk_to_mc(
    uacpi_namespace_node *node,
    const uacpi_char *method,
    uacpi_i32 *out_mc)
{
    uacpi_u64 dk = 0;
    if (uacpi_eval_simple_integer(node, method, &dk) != UACPI_STATUS_OK)
        return 0;
    /* Valid ACPI _TMP/_CRT/_HOT/_PSV readings are in 0.1 Kelvin (200.0K..500.0K). */
    if (dk < 2000u || dk > 5000u)
        return 0;
    *out_mc = ((uacpi_i32)dk - 2732) * 100;
    return 1;
}

static uacpi_iteration_decision hues_ac_cb(
    void *user,
    uacpi_namespace_node *node,
    uacpi_u32 node_depth)
{
    static const uacpi_char *const ac_hids[] = { "ACPI0003", UACPI_NULL };
    struct HuesPowerOut *out = (struct HuesPowerOut *)user;
    uacpi_u64 psr = 0;
    uacpi_object_name nm;
    (void)node_depth;

    if (!uacpi_device_matches_pnp_id(node, ac_hids)) {
        /*
         * Fallback identification: some firmwares hide the AC adapter's
         * _HID behind a failing EC-backed method, but a device exposing
         * _PSR is an AC adapter by definition (ACPI 6.5 §10.2.2.5).
         */
        uacpi_namespace_node *psr_node = UACPI_NULL;
        if (uacpi_namespace_node_find(node, "_PSR", &psr_node) != UACPI_STATUS_OK)
            return UACPI_ITERATION_DECISION_CONTINUE;
    }

    nm = uacpi_namespace_node_name(node);
    out->ac_present = 1;
    if (uacpi_eval_simple_integer(node, "_PSR", &psr) == UACPI_STATUS_OK) {
        out->ac_diag |= HUES_AC_DIAG_PSR_OK;
        if (psr != 0)
            out->ac_online = 1;
        uacpi_info(
            "hues: AC adapter %.4s: _PSR ok online=%u\n",
            nm.text,
            (unsigned)out->ac_online);
    } else {
        uacpi_warn(
            "hues: AC adapter %.4s: _PSR unavailable; state unknown\n",
            nm.text);
    }
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static uacpi_iteration_decision hues_bat_cb(
    void *user,
    uacpi_namespace_node *node,
    uacpi_u32 node_depth)
{
    static const uacpi_char *const bat_hids[] = { "PNP0C0A", UACPI_NULL };
    struct HuesPowerOut *out = (struct HuesPowerOut *)user;
    struct HuesBatteryRaw *bat;
    uacpi_u32 sta_flags = 0;
    uacpi_status sta_st;
    uacpi_object_name nm;
    uacpi_object *pkg_obj = UACPI_NULL;
    uacpi_object_array arr;
    int got_info = 0;
    (void)node_depth;

    if (!uacpi_device_matches_pnp_id(node, bat_hids)) {
        /*
         * _HID/_CID evaluation can fail on firmware whose device methods
         * touch an unreachable EC (Infinix YL51A5, 2026-12-24: _STA timed
         * out and the battery was reported as "no PNP0C0A device"). A
         * node that implements _BIF or _BIX is a battery regardless of
         * how its _HID evaluates, so fall back to method presence.
         */
        uacpi_namespace_node *info_node = UACPI_NULL;
        if (uacpi_namespace_node_find(node, "_BIF", &info_node) != UACPI_STATUS_OK &&
            uacpi_namespace_node_find(node, "_BIX", &info_node) != UACPI_STATUS_OK)
            return UACPI_ITERATION_DECISION_CONTINUE;
        uacpi_info(
            "hues: battery %.4s identified by _BIF/_BIX (HID match failed)\n",
            uacpi_namespace_node_name(node).text);
    }

    if (out->battery_count >= HUES_MAX_BATTERIES)
        return UACPI_ITERATION_DECISION_BREAK;

    nm = uacpi_namespace_node_name(node);
    uacpi_info("hues: battery device found: %.4s\n", nm.text);

    bat = &out->batteries[out->battery_count];
    uacpi_memset(bat, 0, sizeof(*bat));

    /*
     * Optimistic policy (tester decision, 2026-12-24): a battery device
     * present in the namespace is always reported as inserted. _STA/_BIX/
     * _BIF/_BST failures degrade the record (diag bits) instead of hiding
     * the battery — a laptop without its battery on screen is worse than
     * a battery with incomplete data.
     */
    bat->present = 1u;
    sta_st = uacpi_eval_sta(node, &sta_flags);
    if (sta_st == UACPI_STATUS_OK) {
        bat->diag |= HUES_BAT_DIAG_STA_OK;
        if ((sta_flags & 0x01u) != 0u)
            bat->diag |= HUES_BAT_DIAG_STA_BIT0;
        if ((sta_flags & 0x10u) != 0u)
            bat->diag |= HUES_BAT_DIAG_STA_PRESENT;
        uacpi_info(
            "hues: battery %.4s: _STA ok flags=0x%02x (reported optimistically)\n",
            nm.text,
            (unsigned)sta_flags);
    } else {
        uacpi_warn(
            "hues: battery %.4s: _STA failed: %s (0x%x); reporting optimistically\n",
            nm.text,
            uacpi_status_to_string(sta_st),
            (unsigned)sta_st);
    }

    bat->name[0] = (uacpi_u8)nm.text[0];
    bat->name[1] = (uacpi_u8)nm.text[1];
    bat->name[2] = (uacpi_u8)nm.text[2];
    bat->name[3] = (uacpi_u8)nm.text[3];
    /* Trim trailing '_' padding in 4-char ACPI namesegs if any. */
    {
        int k = 3;
        while (k > 0 && (bat->name[k] == '_' || bat->name[k] == ' ')) {
            bat->name[k] = 0;
            k--;
        }
    }

    if (bat->present) {
        /* Prefer ACPI 4.0+ _BIX, falling back to classic _BIF. */
        if (uacpi_eval_simple_package(node, "_BIX", &pkg_obj) == UACPI_STATUS_OK
            && pkg_obj != UACPI_NULL
            && uacpi_object_get_package(pkg_obj, &arr) == UACPI_STATUS_OK
            && arr.count >= 16) {
            uacpi_u64 unit = 0, dcap = 0, fcap = 0, dvolt = 0;
            (void)uacpi_object_get_integer(arr.objects[1], &unit);
            (void)uacpi_object_get_integer(arr.objects[2], &dcap);
            (void)uacpi_object_get_integer(arr.objects[3], &fcap);
            (void)uacpi_object_get_integer(arr.objects[5], &dvolt);
            bat->power_unit = (uacpi_u8)(unit & 1u);
            bat->design_capacity = hues_clamp_u32(dcap);
            bat->full_charge_capacity = hues_clamp_u32(fcap);
            bat->design_voltage = hues_clamp_u32(dvolt);
            if (arr.count > 16)
                hues_copy_obj_ascii(arr.objects[16], bat->model, sizeof(bat->model));
            if (arr.count > 19)
                hues_copy_obj_ascii(arr.objects[19], bat->oem, sizeof(bat->oem));
            got_info = 1;
            bat->diag |= HUES_BAT_DIAG_INFO_OK;
        }
        if (pkg_obj != UACPI_NULL) {
            uacpi_object_unref(pkg_obj);
            pkg_obj = UACPI_NULL;
        }

        if (!got_info) {
            if (uacpi_eval_simple_package(node, "_BIF", &pkg_obj) == UACPI_STATUS_OK
                && pkg_obj != UACPI_NULL
                && uacpi_object_get_package(pkg_obj, &arr) == UACPI_STATUS_OK
                && arr.count >= 9) {
                uacpi_u64 unit = 0, dcap = 0, fcap = 0, dvolt = 0;
                (void)uacpi_object_get_integer(arr.objects[0], &unit);
                (void)uacpi_object_get_integer(arr.objects[1], &dcap);
                (void)uacpi_object_get_integer(arr.objects[2], &fcap);
                (void)uacpi_object_get_integer(arr.objects[4], &dvolt);
                bat->power_unit = (uacpi_u8)(unit & 1u);
                bat->design_capacity = hues_clamp_u32(dcap);
                bat->full_charge_capacity = hues_clamp_u32(fcap);
                bat->design_voltage = hues_clamp_u32(dvolt);
                if (arr.count > 9)
                    hues_copy_obj_ascii(arr.objects[9], bat->model, sizeof(bat->model));
                if (arr.count > 12)
                    hues_copy_obj_ascii(arr.objects[12], bat->oem, sizeof(bat->oem));
                got_info = 1;
                bat->diag |= HUES_BAT_DIAG_INFO_OK;
            }
            if (pkg_obj != UACPI_NULL) {
                uacpi_object_unref(pkg_obj);
                pkg_obj = UACPI_NULL;
            }
        }
        if (!got_info) {
            uacpi_warn(
                "hues: battery %.4s: _BIX/_BIF unavailable; capacities unknown\n",
                nm.text);
        }

        if (uacpi_eval_simple_package(node, "_BST", &pkg_obj) == UACPI_STATUS_OK
            && pkg_obj != UACPI_NULL
            && uacpi_object_get_package(pkg_obj, &arr) == UACPI_STATUS_OK
            && arr.count >= 4) {
            uacpi_u64 bst_state = 0, rate = 0, rem = 0, pvolt = 0;
            (void)uacpi_object_get_integer(arr.objects[0], &bst_state);
            (void)uacpi_object_get_integer(arr.objects[1], &rate);
            (void)uacpi_object_get_integer(arr.objects[2], &rem);
            (void)uacpi_object_get_integer(arr.objects[3], &pvolt);
            bat->state = (uacpi_u8)(bst_state & 0x07u);
            bat->present_rate = hues_clamp_u32(rate);
            bat->remaining_capacity = hues_clamp_u32(rem);
            bat->present_voltage = hues_clamp_u32(pvolt);
            bat->diag |= HUES_BAT_DIAG_BST_OK;
        } else {
            uacpi_warn(
                "hues: battery %.4s: _BST unavailable; state unknown\n",
                nm.text);
        }
        if (pkg_obj != UACPI_NULL) {
            uacpi_object_unref(pkg_obj);
            pkg_obj = UACPI_NULL;
        }
    }

    uacpi_info(
        "hues: battery %.4s reported: present=%u diag=0x%02x\n",
        nm.text,
        (unsigned)bat->present,
        (unsigned)bat->diag);
    out->battery_count++;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static uacpi_iteration_decision hues_tz_cb(
    void *user,
    uacpi_namespace_node *node,
    uacpi_u32 node_depth)
{
    struct HuesPowerOut *out = (struct HuesPowerOut *)user;
    struct HuesThermalRaw *tz;
    uacpi_i32 temp_mc = 0;
    uacpi_object_name nm;
    (void)node_depth;

    if (out->thermal_count >= HUES_MAX_THERMALS)
        return UACPI_ITERATION_DECISION_BREAK;

    nm = uacpi_namespace_node_name(node);
    tz = &out->thermals[out->thermal_count];
    uacpi_memset(tz, 0, sizeof(*tz));

    /* Optimistic policy (tester decision, 2026-12-24): the zone is always
     * reported; a failed _TMP/_CRT/_HOT/_PSV only clears the matching valid
     * bit and the value shows up as unknown. */
    if (hues_eval_dk_to_mc(node, "_TMP", &temp_mc)) {
        tz->temp_mc = temp_mc;
        tz->flags |= HUES_TZ_FLAG_TEMP_VALID;
    } else {
        uacpi_warn(
            "hues: thermal zone %.4s: _TMP unavailable; temp unknown\n",
            nm.text);
    }
    if (hues_eval_dk_to_mc(node, "_CRT", &tz->crit_mc))
        tz->flags |= HUES_TZ_FLAG_CRIT_VALID;
    if (hues_eval_dk_to_mc(node, "_HOT", &tz->hot_mc))
        tz->flags |= HUES_TZ_FLAG_HOT_VALID;
    if (hues_eval_dk_to_mc(node, "_PSV", &tz->psv_mc))
        tz->flags |= HUES_TZ_FLAG_PSV_VALID;

    tz->label[0] = (uacpi_u8)nm.text[0];
    tz->label[1] = (uacpi_u8)nm.text[1];
    tz->label[2] = (uacpi_u8)nm.text[2];
    tz->label[3] = (uacpi_u8)nm.text[3];
    {
        int k = 3;
        while (k > 0 && (tz->label[k] == '_' || tz->label[k] == ' ')) {
            tz->label[k] = 0;
            k--;
        }
    }

    uacpi_info(
        "hues: thermal zone %.4s reported (flags=0x%02x)\n",
        nm.text,
        (unsigned)tz->flags);
    out->thermal_count++;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

#define HUES_POWER_S5_ONLY_BIT (1u << 31)

static uacpi_u8 g_cached_s5_valid = 0u;
static uacpi_u8 g_cached_s5_typa = 0u;
static uacpi_u8 g_cached_s5_typb = 0u;
static uacpi_u8 g_cached_s5_diag = HUES_S5_DIAG_UNKNOWN;
static uacpi_u8 g_cached_s5_status_code = 0u;
static uacpi_u8 g_cached_s5_logged = 0u;
static uacpi_size g_cached_s5_count = 0u;

static void hues_reset_cached_s5(void)
{
    g_cached_s5_valid = 0u;
    g_cached_s5_typa = 0u;
    g_cached_s5_typb = 0u;
    g_cached_s5_diag = HUES_S5_DIAG_UNKNOWN;
    g_cached_s5_status_code = 0u;
    g_cached_s5_logged = 0u;
    g_cached_s5_count = 0u;
}

static int hues_cached_s5_values(uacpi_u8 *out_typa, uacpi_u8 *out_typb)
{
    if (!g_cached_s5_valid)
        return 0;
    if (out_typa != UACPI_NULL)
        *out_typa = g_cached_s5_typa;
    if (out_typb != UACPI_NULL)
        *out_typb = g_cached_s5_typb;
    return 1;
}

static void hues_probe_s5_ns(
    uacpi_u8 *out_avail,
    uacpi_u8 *out_typa,
    uacpi_u8 *out_typb,
    uacpi_u8 *out_diag,
    uacpi_u8 *out_status_code)
{
    uacpi_object *s5_obj = UACPI_NULL;
    uacpi_object_array s5_arr;
    uacpi_namespace_node *s5_node = UACPI_NULL;
    uacpi_status find_st;

    *out_avail = 0u;
    *out_typa = 0u;
    *out_typb = 0u;
    *out_diag = HUES_S5_DIAG_UNKNOWN;
    *out_status_code = 0u;

    find_st = uacpi_namespace_node_find(uacpi_namespace_root(), "_S5_", &s5_node);
    if (find_st != UACPI_STATUS_OK || s5_node == UACPI_NULL) {
        *out_diag = HUES_S5_DIAG_NOT_FOUND;
        *out_status_code = hues_encode_status_u8(find_st);
        uacpi_warn(
            "hues: _S5_ lookup failed: %s (0x%x)\n",
            uacpi_status_to_string(find_st),
            (unsigned)find_st);
        return;
    }

    {
        uacpi_status eval_st = uacpi_eval_simple_package(uacpi_namespace_root(), "_S5_", &s5_obj);
        if (eval_st != UACPI_STATUS_OK || s5_obj == UACPI_NULL) {
            *out_diag = HUES_S5_DIAG_EVAL_ERROR;
            *out_status_code = hues_encode_status_u8(eval_st);
            uacpi_warn(
                "hues: _S5_ eval failed: %s (0x%x)\n",
                uacpi_status_to_string(eval_st),
                (unsigned)eval_st);
        } else if (uacpi_object_get_package(s5_obj, &s5_arr) != UACPI_STATUS_OK
                   || s5_arr.count == 0) {
            *out_diag = HUES_S5_DIAG_BAD_PACKAGE;
            *out_status_code = hues_encode_status_u8(UACPI_STATUS_TYPE_MISMATCH);
            uacpi_warn("hues: _S5_ package empty or invalid (count=%zu)\n", s5_arr.count);
        } else {
            uacpi_u64 a = 0, b = 0;
            uacpi_status st_a = uacpi_object_get_integer(s5_arr.objects[0], &a);
            if (st_a != UACPI_STATUS_OK) {
                *out_diag = HUES_S5_DIAG_BAD_PACKAGE;
                *out_status_code = hues_encode_status_u8(st_a);
                uacpi_warn(
                    "hues: _S5_[0] is not an integer: %s (0x%x)\n",
                    uacpi_status_to_string(st_a),
                    (unsigned)st_a);
            } else if (s5_arr.count >= 2) {
                uacpi_status st_b = uacpi_object_get_integer(s5_arr.objects[1], &b);
                if (st_b != UACPI_STATUS_OK) {
                    *out_diag = HUES_S5_DIAG_BAD_PACKAGE;
                    *out_status_code = hues_encode_status_u8(st_b);
                    uacpi_warn(
                        "hues: _S5_[1] is not an integer: %s (0x%x)\n",
                        uacpi_status_to_string(st_b),
                        (unsigned)st_b);
                } else {
                    *out_typa = (uacpi_u8)(a & 0x7u);
                    *out_typb = (uacpi_u8)(b & 0x7u);
                    *out_avail = 1u;
                    *out_diag = HUES_S5_DIAG_OK;
                    *out_status_code = 0u;
                }
            } else {
                /* Single-element _S5_ package: ACPI §7.4.2.5 packs SLP_TYPb in bits 10:8. */
                *out_typa = (uacpi_u8)(a & 0x7u);
                *out_typb = (uacpi_u8)((a >> 8u) & 0x7u);
                *out_avail = 1u;
                *out_diag = HUES_S5_DIAG_OK;
                *out_status_code = 0u;
            }
            if (*out_avail) {
                g_cached_s5_valid = 1u;
                g_cached_s5_typa = *out_typa;
                g_cached_s5_typb = *out_typb;
                g_cached_s5_diag = HUES_S5_DIAG_OK;
                g_cached_s5_status_code = 0u;
                if (!g_cached_s5_logged || g_cached_s5_count != s5_arr.count) {
                    g_cached_s5_logged = 1u;
                    g_cached_s5_count = s5_arr.count;
                    uacpi_info(
                        "hues: _S5_ resolved slp_typa=%u slp_typb=%u (count=%zu)\n",
                        (unsigned)*out_typa,
                        (unsigned)*out_typb,
                        s5_arr.count);
                }
            }
        }
    }

    if (s5_obj != UACPI_NULL)
        uacpi_object_unref(s5_obj);
}

/*
 * Raw-AML recovery implemented in Rust over the sealed archive (shared
 * scanner with the kernel S5 fallback). Returns 0 when nothing is found,
 * otherwise a packed positive value (1 << 16) | (typb << 8) | typa — the
 * same encoding as the phase-4 result, so no pointers cross the boundary.
 */
extern int hues_rust_archive_s5(void);

static void hues_probe_s5(
    uacpi_u8 *out_avail,
    uacpi_u8 *out_typa,
    uacpi_u8 *out_typb,
    uacpi_u8 *out_diag,
    uacpi_u8 *out_status_code)
{
    hues_probe_s5_ns(out_avail, out_typa, out_typb, out_diag, out_status_code);
    if (*out_avail)
        return;
    /*
     * The namespace load may have dropped the declaration (or shipped a
     * package the interpreter rejects). Recover the values from raw AML so
     * prepare_for_sleep paths still see valid SLP_TYPs.
     */
    {
        int packed = hues_rust_archive_s5();
        if (packed <= 0)
            return;
        *out_typa = (uacpi_u8)((unsigned)packed & 0x7u);
        *out_typb = (uacpi_u8)(((unsigned)packed >> 8) & 0x7u);
        *out_avail = 1u;
        *out_diag = HUES_S5_DIAG_OK;
        *out_status_code = 0u;
        g_cached_s5_valid = 1u;
        g_cached_s5_typa = *out_typa;
        g_cached_s5_typb = *out_typb;
        g_cached_s5_diag = HUES_S5_DIAG_OK;
        g_cached_s5_status_code = 0u;
        uacpi_info(
            "hues: _S5_ recovered from raw archive AML: %u/%u\n",
            (unsigned)*out_typa,
            (unsigned)*out_typb);
    }
}

static void hues_cache_s5_after_load(void)
{
    uacpi_u8 avail = 0u, typa = 0u, typb = 0u, diag = 0u, status_code = 0u;
    hues_probe_s5(&avail, &typa, &typb, &diag, &status_code);
    if (!avail) {
        g_cached_s5_diag = diag;
        g_cached_s5_status_code = status_code;
    }
}

struct HuesNamespaceCensus {
    uacpi_u32 devices;
    uacpi_u32 battery_methods;
    uacpi_u32 ac_methods;
    uacpi_u32 thermal_zones;
};

static uacpi_iteration_decision hues_census_cb(
    void *user,
    uacpi_namespace_node *node,
    uacpi_u32 node_depth)
{
    struct HuesNamespaceCensus *census = (struct HuesNamespaceCensus *)user;
    uacpi_namespace_node *probe = UACPI_NULL;
    (void)node_depth;

    census->devices++;
    if (uacpi_namespace_node_find(node, "_BIF", &probe) == UACPI_STATUS_OK ||
        uacpi_namespace_node_find(node, "_BIX", &probe) == UACPI_STATUS_OK)
        census->battery_methods++;
    if (uacpi_namespace_node_find(node, "_PSR", &probe) == UACPI_STATUS_OK)
        census->ac_methods++;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static uacpi_iteration_decision hues_census_tz_cb(
    void *user,
    uacpi_namespace_node *node,
    uacpi_u32 node_depth)
{
    struct HuesNamespaceCensus *census = (struct HuesNamespaceCensus *)user;
    (void)node;
    (void)node_depth;
    census->thermal_zones++;
    return UACPI_ITERATION_DECISION_CONTINUE;
}

/*
 * Independent, _HID-free view of what the namespace actually contains.
 *
 * The 2026-12-24 Infinix failure mode was indistinguishable from "the
 * battery device was never loaded" versus "the battery device is present
 * but its _HID/_CID evaluation fails". These counters separate the two in
 * one log line without touching _STA (and therefore without EC I/O).
 */
static void hues_log_namespace_census(void)
{
    static int logged_once = 0;
    static struct HuesNamespaceCensus last = { 0, 0, 0, 0 };
    struct HuesNamespaceCensus census = { 0, 0, 0, 0 };
    (void)uacpi_namespace_for_each_child(
        uacpi_namespace_root(),
        hues_census_cb,
        UACPI_NULL,
        UACPI_OBJECT_DEVICE_BIT,
        UACPI_MAX_DEPTH_ANY,
        &census);
    (void)uacpi_namespace_for_each_child(
        uacpi_namespace_root(),
        hues_census_tz_cb,
        UACPI_NULL,
        UACPI_OBJECT_THERMAL_ZONE_BIT,
        UACPI_MAX_DEPTH_ANY,
        &census);
    if (!logged_once
        || census.devices != last.devices
        || census.battery_methods != last.battery_methods
        || census.ac_methods != last.ac_methods
        || census.thermal_zones != last.thermal_zones) {
        logged_once = 1;
        last = census;
        uacpi_info(
            "hues: namespace census: devices=%u battery_methods=%u ac_methods=%u tz=%u\n",
            (unsigned)census.devices,
            (unsigned)census.battery_methods,
            (unsigned)census.ac_methods,
            (unsigned)census.thermal_zones);
    }
}

int hues_uacpi_collect_power(
    uacpi_u32 loop_timeout_secs,
    uacpi_u32 max_stack_depth,
    struct HuesPowerOut *out)
{
    uacpi_u32 s5_only = (loop_timeout_secs & HUES_POWER_S5_ONLY_BIT) != 0u;
    uacpi_u32 eff_timeout = loop_timeout_secs & ~HUES_POWER_S5_ONLY_BIT;

    if (out == UACPI_NULL)
        return (int)UACPI_STATUS_INVALID_ARGUMENT;
    uacpi_memset(out, 0, sizeof(*out));

    uacpi_context_set_loop_timeout(eff_timeout);
    uacpi_context_set_max_call_stack_depth(max_stack_depth);

    if (g_uacpi_rt_ctx.fadt.reset_reg.address != 0)
        out->reset_reg_available = 1u;

    /* Evaluate \_S5_ before EC initialization so a slow/broken EC cannot hide or stall S5. */
    hues_probe_s5(
        &out->s5_available,
        &out->s5_slp_typa,
        &out->s5_slp_typb,
        &out->s5_diag,
        &out->s5_status_code);
    if (!out->s5_available && g_cached_s5_valid) {
        out->s5_available = 1u;
        out->s5_slp_typa = g_cached_s5_typa;
        out->s5_slp_typb = g_cached_s5_typb;
        out->s5_diag = HUES_S5_DIAG_OK;
        out->s5_status_code = 0u;
    }
    if (s5_only) {
        return (int)UACPI_STATUS_OK;
    }

    hues_ec_arm_from_channel();
    hues_ensure_ec_handler();
    out->ec_active = g_hues_ec_hw_present ? 1u : 0u;
    hues_log_namespace_census();

    /*
     * Do NOT use uacpi_find_devices() here: its find_one_device() evaluates
     * _STA and SKIPS the device entirely when the evaluation errors. On the
     * Infinix bare-metal laptop (2026-12-24) the battery _STA reads EC cells
     * and the EC was unreachable, so the battery vanished before the
     * callback ever ran — the root cause of "battery in the ACPI tables but
     * acpi -b finds nothing". Walk every Device node and match the PNP id
     * inside the callbacks instead; namespace_for_each_child never filters
     * on _STA.
     */
    (void)uacpi_namespace_for_each_child(
        uacpi_namespace_root(),
        hues_ac_cb,
        UACPI_NULL,
        UACPI_OBJECT_DEVICE_BIT,
        UACPI_MAX_DEPTH_ANY,
        out);
    (void)uacpi_namespace_for_each_child(
        uacpi_namespace_root(),
        hues_bat_cb,
        UACPI_NULL,
        UACPI_OBJECT_DEVICE_BIT,
        UACPI_MAX_DEPTH_ANY,
        out);
    (void)uacpi_namespace_for_each_child(
        uacpi_namespace_root(),
        hues_tz_cb,
        UACPI_NULL,
        UACPI_OBJECT_THERMAL_ZONE_BIT,
        UACPI_MAX_DEPTH_ANY,
        out);

    {
        static int power_logged_once = 0;
        static uacpi_u32 last_ac_present = 0, last_ac_online = 0;
        static uacpi_u32 last_bat = 0, last_tz = 0, last_ec = 0;
        if (!power_logged_once
            || out->ac_present != last_ac_present
            || out->ac_online != last_ac_online
            || out->battery_count != last_bat
            || out->thermal_count != last_tz
            || out->ec_active != last_ec) {
            power_logged_once = 1;
            last_ac_present = out->ac_present;
            last_ac_online = out->ac_online;
            last_bat = out->battery_count;
            last_tz = out->thermal_count;
            last_ec = out->ec_active;
            uacpi_info(
                "hues: power snapshot collected: ac=%u/%u bat=%u tz=%u ec_active=%u\n",
                (unsigned)out->ac_present,
                (unsigned)out->ac_online,
                (unsigned)out->battery_count,
                (unsigned)out->thermal_count,
                (unsigned)out->ec_active);
        }
    }
    return (int)UACPI_STATUS_OK;
}
