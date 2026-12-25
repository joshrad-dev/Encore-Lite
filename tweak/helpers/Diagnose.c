// For encore-patch patch <bundle id> --diagnose. A crash of the app leaves encore-crash.txt in the app's own Library/Caches: the registers, the
// callers and the Swift types on the stack, which say what SwiftUI was busy with. encore-stderr.txt there has the messages of fatal errors.
//
// The process is broken by then, and may have stopped anywhere, holding any lock. So the handler only copies memory with a system call that
// fails instead of crashing, and writes to a file that is open already: no Swift, no dyld, no stdio, no allocation. The names of types are read
// from their records, and the list of images is made while the app is well. The crash then goes on to the system's own report.
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ucontext.h>
#include <dispatch/dispatch.h>
#include <unistd.h>
#include <dlfcn.h>

#include <TargetConditionals.h>
#if TARGET_OS_OSX
static const uint64_t kAddress = 0x00007fffffffffff;        // without a pointer's signature
#else
static const uint64_t kAddress = 0x0000007fffffffff;
#endif
static struct { uint64_t start, end; char name[48]; } images[3000];
static _Atomic int imageCount;
static struct sigaction before[32];
static int report = -1;
static mach_port_t self;

// ---- while the app is well
static void added(const struct mach_header *h, intptr_t slide) {
    const struct mach_header_64 *m = (const void *)h; Dl_info info;
    int i = atomic_load(&imageCount); if (i >= 3000) return;
    const struct load_command *c = (const void *)(m + 1);
    for (uint32_t k = 0; k < m->ncmds; k++, c = (const void *)((const char *)c + c->cmdsize)) {
        const struct segment_command_64 *s = (const void *)c;
        if (c->cmd == LC_SEGMENT_64 && !strcmp(s->segname, "__TEXT")) { images[i].start = (uint64_t)h; images[i].end = (uint64_t)h + s->vmsize; }
    }
    const char *n = dladdr(h, &info) && info.dli_fname ? info.dli_fname : "?", *leaf = strrchr(n, '/');
    strlcpy(images[i].name, leaf ? leaf + 1 : n, sizeof images[i].name);
    atomic_store(&imageCount, i + 1);                       // dyld calls this for one image at a time
}

// ---- after the crash
static char out[512]; static size_t used;
static void flush(void) { for (size_t at = 0; at < used;) { ssize_t n = write(report, out + at, used - at); if (n <= 0) break; at += n; } used = 0; }
static void put(char c) { if (used == sizeof out) flush(); out[used++] = c; }
static void text(const char *s) { while (*s) put(*s++); }
static void hex(uint64_t v) { text("0x"); int s = 60; while (s && !(v >> s & 15)) s -= 4; for (; s >= 0; s -= 4) put("0123456789abcdef"[v >> s & 15]); }
static void number(int v) { if (v < 0) { put('-'); v = -v; } if (v > 9) number(v / 10); put('0' + v % 10); }

static bool peek(uint64_t at, void *to, size_t n) {
    vm_size_t got = 0;
    return at > 0x100000 && at < kAddress && !vm_read_overwrite(self, at, n, (vm_address_t)to, &got) && got == n;
}
static uint64_t relative(uint64_t at, bool mayBeIndirect) {
    int32_t d; if (!peek(at, &d, 4) || !d) return 0;
    uint64_t to = at + (int64_t)(mayBeIndirect ? d & ~1 : d);
    if (mayBeIndirect && d & 1) { if (!peek(to, &to, 8)) return 0; to &= kAddress; }
    return to;
}
static void nameAt(uint64_t at) {
    for (int i = 0; i < 120; i++) { char c; if (!peek(at + i, &c, 1) || !c) return; put(c < 32 || c > 126 ? '?' : c); }
}
static void context(uint64_t descriptor, int depth) {       // Module.Outer.Inner
    uint32_t flags; if (depth > 6 || !peek(descriptor, &flags, 4)) return;
    const int kind = flags & 31; uint64_t parent = relative(descriptor + 4, true);
    if (parent) { context(parent, depth + 1); put('.'); }
    if (kind == 0 || (kind >= 16 && kind <= 18)) nameAt(relative(descriptor + 8, false));
    else text(kind == 1 ? "(extension)" : kind == 2 ? "(private)" : "?");
}
// The record of a struct or an enum, which starts with its kind and the address of its description.
static bool isType(uint64_t p, uint64_t *descriptor, uint32_t *flags) {
    uint64_t head[2];
    if ((p & 7) || !peek(p, head, sizeof head) || head[0] < 0x200 || head[0] > 0x202) return false;
    *descriptor = head[1] & kAddress;
    return !(*descriptor & 3) && peek(*descriptor, flags, 4) && ((*flags & 31) == 17 || (*flags & 31) == 18) && relative(*descriptor + 8, false);
}
static int budget;                                          // names per type, as they nest without end in SwiftUI
static void type(uint64_t p, int depth) {
    uint64_t d; uint32_t flags; p &= kAddress;
    if (--budget < 0 || depth > 12) { text("..."); return; }
    if (!isType(p, &d, &flags)) {
        uint64_t kind = 0; peek(p, &kind, 8);
        if (kind == 0x301) { uint64_t n = 0; peek(p + 8, &n, 8); put('('); for (uint64_t i = 0; i < n && i < 16; i++) { uint64_t e = 0; peek(p + 24 + i * 16, &e, 8); if (i) text(", "); type(e, depth + 1); } put(')'); return; }
        if (kind > 0x7ff || !kind) {                        // a class: its description is after the parts of an Objective-C class
            uint64_t c = 0; uint32_t f = 0; if (peek(p + 64, &c, 8) && (c &= kAddress) && !(c & 3) && peek(c, &f, 4) && (f & 31) == 16) { context(c, 0); return; }
        }
        text(kind == 0x302 ? "a function" : kind == 0x303 ? "a protocol type" : "?"); if (kind < 0x800) { put('<'); hex(kind); put('>'); }
        return;
    }
    context(d, 0);
    uint16_t counts[4];                                     // parameters, requirements, key arguments, extra
    if (!(flags & 0x80) || !peek(d + 36, counts, sizeof counts)) return;
    put('<');
    for (int i = 0; i < counts[0] && i < 12; i++) { uint64_t a = 0; peek(p + 16 + i * 8, &a, 8); if (i) text(", "); type(a, depth + 1); }
    put('>');
}
static void place(uint64_t pc) {
    pc &= kAddress;
    for (int i = 0, n = atomic_load(&imageCount); i < n; i++) if (pc >= images[i].start && pc < images[i].end) { text(images[i].name); put('+'); hex(pc - images[i].start); return; }
    hex(pc);
}
// What a word of memory is: code, a type, or an object of a Swift class.
static void meaning(uint64_t v) {
    uint64_t p = v & kAddress, d, isa; uint32_t f;
    if (p < 0x100000) return;
    for (int i = 0, n = atomic_load(&imageCount); i < n; i++) if (p >= images[i].start && p < images[i].end) { text(" code "); place(p); return; }
    if (isType(p, &d, &f)) { text(" type "); budget = 30; type(p, 0); return; }
    if ((p & 7) || !peek(p, &isa, 8)) return;
    isa &= kAddress & ~7ull;
    if (peek(isa + 64, &d, 8) && (d &= kAddress) && !(d & 3) && peek(d, &f, 4) && (f & 31) == 16) { text(" object "); context(d, 0); }
}
// The memory around an address, a word per line: the view that a property on the stack is a part of.
static void around(uint64_t at) {
    for (uint64_t p = (at & ~7ull) - 0x180; p < (at & ~7ull) + 0x100; p += 8) {
        uint64_t v; if (!peek(p, &v, 8)) continue;
        text(p < at ? "    -" : "    +"); hex(p < at ? at - p : p - at); put(' '); hex(v); meaning(v); put('\n');
    }
    flush();
}
static void crashed(int signalNumber, siginfo_t *info, void *context_) {
    static atomic_flag busy = ATOMIC_FLAG_INIT;
    static uint64_t seen[256]; uint64_t d; uint32_t flags;
    if (atomic_flag_test_and_set(&busy)) { signal(signalNumber, SIG_DFL); return; }      // again: the app's handler passed it back, or this failed
    const ucontext_t *u = context_; uint64_t x[33]; memcpy(x, &u->uc_mcontext->__ss, sizeof x);  // x0-x28, fp, lr, sp, pc
    text("\n=== signal "); number(signalNumber); text(" at "); hex((uint64_t)info->si_addr); text("\npc "); place(x[32]); text("\nlr "); place(x[30]); put('\n'); flush();
    for (int i = 0; i < 29; i++) {
        uint64_t w[4]; put('x'); number(i); put(' '); hex(x[i]);
        if (peek(x[i] & kAddress, w, sizeof w)) { text(" ->"); for (int k = 0; k < 4; k++) { put(' '); hex(w[k]); } }
        if (isType(x[i] & kAddress, &d, &flags)) { text("  type "); budget = 40; type(x[i], 0); } else meaning(x[i]);
        put('\n');
    }
    flush();
    const uint64_t sp = x[31] & kAddress;
    for (int i = 19; i < 29; i++) {                         // the registers that keep their values across calls
        const uint64_t p = x[i] & kAddress; bool old = p < sp || p > sp + 0x40000;
        for (int k = 19; k < i; k++) old |= (x[k] & kAddress) == p;
        if (old) continue;
        text("around x"); number(i); put('\n'); around(p);
    }
    uint64_t fp = x[29] & kAddress, from = x[31] & kAddress; int count = 0;
    for (int depth = 0; depth < 90 && fp; depth++) {
        uint64_t link[2]; if (!peek(fp, link, sizeof link)) break;
        put('#'); number(depth); text(" returns to "); place(link[1]); put('\n');
        for (uint64_t at = from; at < fp && at < from + 0x2000; at += 8) {
            uint64_t p; if (!peek(at, &p, 8)) break;
            p &= kAddress; bool old = false;
            for (int i = 0; i < count; i++) old |= seen[i] == p;
            if (old || !isType(p, &d, &flags)) continue;
            if (count < 256) seen[count++] = p;
            text("    fp-"); hex(fp - at); put(' '); budget = 60; type(p, 0); put('\n');
        }
        flush();
        from = fp + 16; if ((link[0] & kAddress) <= fp) break; fp = link[0] & kAddress;
    }
    text("=== end\n"); flush();
    sigaction(signalNumber, &before[signalNumber], NULL);   // the instruction runs again, for the app's own handler or the system's report
}
static void watch(void) {
    static const int numbers[] = {SIGSEGV, SIGBUS, SIGTRAP, SIGILL, SIGABRT};
    for (int i = 0; i < 5; i++) {
        struct sigaction now; sigaction(numbers[i], NULL, &now);
        if ((now.sa_flags & SA_SIGINFO) && now.sa_sigaction == crashed) continue;
        before[numbers[i]] = now;
        struct sigaction mine = {.sa_sigaction = crashed, .sa_flags = SA_SIGINFO}; sigemptyset(&mine.sa_mask);
        sigaction(numbers[i], &mine, NULL);
    }
}
__attribute__((constructor)) static void diagnose(void) {
    const char *home = getenv("HOME"); char path[PATH_MAX];
    if (!home) return;
    snprintf(path, sizeof path, "%s/Library/Caches/encore-crash.txt", home);
    if ((report = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644)) < 0) return;
    snprintf(path, sizeof path, "%s/Library/Caches/encore-stderr.txt", home);
    int file = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644); if (file >= 0) { dup2(file, 2); close(file); }
    self = mach_task_self();
    _dyld_register_func_for_add_image(added);
    watch();
    for (int s = 1; s <= 3; s++) dispatch_after(dispatch_time(DISPATCH_TIME_NOW, s * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ watch(); });  // the app's own handlers come later
}
