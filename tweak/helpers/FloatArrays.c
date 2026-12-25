// Companion to shims/mobile/StaticArrays.c, which knew static arrays of String, Int and Double only up to release 0.4.3.
// Gives static [Float] arrays their element type too, so that bridging them to NSArray does not read numbers as objects.
// Acts only on arrays StaticArrays.c leaves alone, so the order in which the two run does not matter.
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <os/log.h>

typedef struct { const void *value; size_t state; } MetadataResponse;
enum { kHeaderWords = 4 };

static bool looksLikeString(const uint64_t *e) {
    unsigned d = (unsigned)(e[1] >> 60);
    if (d == 0x8) {
        uint64_t count = e[0] & 0x0000ffffffffffffULL;
        return (e[1] & 0x0fffffffffffffffULL) > 0x100000000ULL && (e[0] >> 60) >= 0x8 && count > 0 && count < (1u << 24);
    }
    return d == 0xE;
}
// What StaticArrays.c gives a type of its own.
static bool alreadyKnown(const uint64_t *e, uint64_t count, uint64_t left) {
    if (count * 2 <= left) {
        bool all = true;
        for (uint64_t i = 0; all && i < count; i++) all = looksLikeString(e + 2 * i);
        if (all) return true;
    }
    if (count > left) return false;
    bool any = false, allDouble = true, allInt = true;
    for (uint64_t i = 0; i < count; i++) {
        if (!e[i]) continue;
        any = true;
        unsigned x = (unsigned)((e[i] >> 52) & 0x7ff);
        if (x < 0x3b0 || x > 0x440) allDouble = false;
        int64_t v = (int64_t)e[i];
        if (v > (1LL << 47) || v < -(1LL << 47)) allInt = false;
    }
    return (any && allDouble) || allInt;
}
// Every element is a plausible Float, the padding is zero, and what follows is a pointer (the next static object) and not more
// of a longer element, as in an array of points.
static bool isFloatArray(const uint64_t *e, uint64_t count, uint64_t left) {
    const uint64_t words = (count + 1) / 2;
    if (words >= left) return false;
    const uint32_t *f = (const uint32_t *)e;
    bool any = false;
    for (uint64_t i = 0; i < count; i++) {
        if (!f[i]) continue;
        unsigned x = (f[i] >> 23) & 0xff;
        if (x < 0x60 || x > 0x98) return false;
        any = true;
    }
    if (!any || ((count & 1) && f[count])) return false;
    return e[words] >= 0x100000000ULL && e[words] < 0x1000000000ULL * 0x10;
}

int encoreRetypeFloats(uint64_t *w, size_t n, const void *standIn, const void *typed) {
    int done = 0;
    for (size_t i = 0; i + kHeaderWords < n; i++) {
        if (w[i] != (uint64_t)(uintptr_t)standIn) continue;
        uint64_t count = w[i + 2], capacity = w[i + 3] >> 1;
        if ((w[i + 1] >> 32) != 0x80000004 || !count || count > capacity || capacity > (1u << 24)) continue;
        const uint64_t *e = w + i + kHeaderWords; const uint64_t left = n - i - kHeaderWords;
        if (alreadyKnown(e, count, left) || !isFloatArray(e, count, left)) continue;
        vm_address_t page = (vm_address_t)&w[i] & ~(vm_address_t)0x3fff;
        if (vm_protect(mach_task_self(), page, 0x4000, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) continue;
        w[i] = (uint64_t)(uintptr_t)typed; done++;
    }
    return done;
}

const void *encoreFloatStorage(void) {
    void *core = dlopen("/usr/lib/swift/libswiftCore.dylib", RTLD_LAZY | RTLD_NOLOAD);
    if (!core) return NULL;
    MetadataResponse (*get)(size_t, const void *const *, const void *) =
        (MetadataResponse (*)(size_t, const void *const *, const void *))dlsym(core, "swift_getGenericMetadata");
    const void *descriptor = dlsym(core, "$ss23_ContiguousArrayStorageCMn"), *args[1] = {dlsym(core, "$sSfN")};
    return get && descriptor && args[0] ? get(0, args, descriptor).value : NULL;
}

int encoreRetypeImage(const struct mach_header *header, intptr_t slide, const void *standIn, const void *typed) {
    if (header->magic != MH_MAGIC_64) return 0;
    const struct mach_header_64 *mh = (const void *)header;
    const struct load_command *lc = (const void *)(mh + 1);
    int done = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++, lc = (const void *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const void *)lc;
        if (strncmp(seg->segname, "__DATA", 6)) continue;
        const struct section_64 *s = (const void *)(seg + 1);
        for (uint32_t k = 0; k < seg->nsects; k++)          // where the compiler puts them
            if (!strncmp(s[k].sectname, "__const", 16) || !strncmp(s[k].sectname, "__data", 16))
                done += encoreRetypeFloats((uint64_t *)(s[k].addr + slide), s[k].size / 8, standIn, typed);
    }
    return done;
}

#ifndef HOST_TEST
static const void *gStandIn, *gTyped;
static void added(const struct mach_header *mh, intptr_t slide) {
    Dl_info info;                                           // the app's own code only
    if (!dladdr(mh, &info) || !info.dli_fname || !strstr(info.dli_fname, "/containers/Bundle/Application/")) return;
    if (strstr(info.dli_fname, "/Frameworks/encore-lite/")) return;
    int n = encoreRetypeImage(mh, slide, gStandIn, gTyped);
    if (n) os_log(OS_LOG_DEFAULT, "encore: %d static Float arrays in %{public}s", n, strrchr(info.dli_fname, '/') + 1);
}
__attribute__((constructor)) static void start(void) {
    gStandIn = dlsym(RTLD_DEFAULT, "$ss20__StaticArrayStorageCN");
    gTyped = encoreFloatStorage();
    if (gStandIn && gTyped) _dyld_register_func_for_add_image(added);
    else os_log_error(OS_LOG_DEFAULT, "encore: no Float arrays (%d %d)", gStandIn != NULL, gTyped != NULL);
}
#endif
