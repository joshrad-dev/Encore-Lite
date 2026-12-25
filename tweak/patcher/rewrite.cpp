// Point an app binary's missing imports at the compatibility library.
//
// C++ port of rewrite_macho() in scripts/rewrite_app.py for apps that stay on iOS 16's SwiftUI. The two must give the same
// bytes for the same findings (tweak/tests/parity_macho.py); the reasons behind each rule are documented there and in
// docs/REWRITE-IOS16.md.
#include "rewrite.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <stdexcept>

namespace {

enum : uint32_t {
    MAGIC = 0xFEEDFACF, LC_SEGMENT = 0x19, LC_DYLIB = 0xC, LC_WEAK = 0x80000018, LC_REEXPORT = 0x8000001F, LC_UPWARD = 0x80000023,
    LC_LAZY = 0x20, LC_ID = 0xD, LC_CHAINED = 0x80000034, LC_SYMBOLS = 0x2, READ_ONLY = 0x10,
};
[[noreturn]] void fail(const std::string &why) { throw std::runtime_error(why); }

template <class T> T load(const Bytes &d, uint64_t at) {
    if (at > d.size() || d.size() - at < sizeof(T)) fail("truncated Mach-O");
    T v; memcpy(&v, d.data() + at, sizeof v); return v;
}
template <class T> void store(Bytes &d, uint64_t at, T v) {
    if (at > d.size() || d.size() - at < sizeof(T)) fail("truncated Mach-O");
    memcpy(d.data() + at, &v, sizeof v);
}
std::string cstring(const Bytes &d, uint64_t at) {
    if (at >= d.size()) fail("name outside the file");
    const void *end = memchr(d.data() + at, 0, d.size() - at);
    if (!end) fail("unterminated name");
    return std::string((const char *)d.data() + at, (const char *)end);
}
bool starts(const std::string &s, const char *p) { return s.compare(0, strlen(p), p) == 0; }
bool ends(const std::string &s, const std::string &p) { return s.size() >= p.size() && !s.compare(s.size() - p.size(), p.size(), p); }
bool isSystem(const std::string &p) { return starts(p, "/System/") || starts(p, "/usr/lib/"); }
bool isLoad(uint32_t c) { return c == LC_DYLIB || c == LC_WEAK || c == LC_REEXPORT || c == LC_UPWARD || c == LC_LAZY; }

void eachCommand(const Bytes &d, const std::function<void(uint32_t cmd, uint32_t size, uint64_t at)> &body) {
    uint32_t n = load<uint32_t>(d, 16); uint64_t at = 32;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t cmd = load<uint32_t>(d, at), size = load<uint32_t>(d, at + 4);
        if (size < 8) fail("bad load command");
        body(cmd, size, at); at += size;
    }
}

const std::string kSwiftUI = "/System/Library/Frameworks/SwiftUI.framework/SwiftUI";

std::string overlayLeaf(const std::string &path) {           // /usr/lib/swift/libswiftNetwork.dylib -> Network
    std::string base = path.substr(path.rfind('/') + 1);
    return starts(base, "libswift") && ends(base, ".dylib") ? base.substr(8, base.size() - 14) : "";
}

void setOrdinal(Bytes &d, const Import &e, uint32_t ordinal) {
    if (e.format == 3) store<uint64_t>(d, e.entryOffset, (load<uint64_t>(d, e.entryOffset) & ~0xFFFFULL) | (ordinal & 0xFFFF));
    else store<uint32_t>(d, e.entryOffset, (load<uint32_t>(d, e.entryOffset) & ~0xFFu) | (ordinal & 0xFF));
}
void setWeak(Bytes &d, const Import &e, bool weak) {
    if (e.format == 3) { uint64_t v = load<uint64_t>(d, e.entryOffset); store<uint64_t>(d, e.entryOffset, weak ? v | 1 << 16 : v & ~(1ULL << 16)); }
    else { uint32_t v = load<uint32_t>(d, e.entryOffset); store<uint32_t>(d, e.entryOffset, weak ? v | 1 << 8 : v & ~(1u << 8)); }
}

// Frameworks absent from iOS 16 whose every import is therefore missing.
const std::set<std::string> kUnmapped = {"libswiftObservation", "MarketplaceKit", "Symbols", "libswiftSynchronization",
                                         "libswift_errno", "libswift_stdio", "libswift_signal"};
const std::set<std::string> kSplitOverlays = {"libswift_errno", "libswift_stdio", "libswift_signal"};
// The only modules whose missing functions get a zero-returning stand-in: apps guard the others at the feature level.
const std::set<std::string> kStandInModules = {"SwiftUI", "SwiftUICore", "UIKit", "Foundation", "CoreGraphics", "Combine",
                                               "Swift", "Observation", "StoreKit"};
// Initializers the compat library wraps under a shorter name of its own.
const std::map<std::string, std::string> kRenamed = {
    {"_$s9WidgetKit19StaticConfigurationV4kind8provider7contentACyxGSS_qd__x5EntryQyd__ctcAA16TimelineProviderRd__lufC", "_$encoreStaticConfiguration"},
    {"_$s9WidgetKit19IntentConfigurationV4kind6intent8provider7contentACyxq_GSS_xmqd__q_5EntryQyd__ctc0C0Qyd__RszAA0C16TimelineProviderRd__lufC", "_$encoreIntentConfiguration"},
    {"_$s7SwiftUI5ImageV10systemNameACSS_tcfC", "_$encoreImageSystemName"},
    {"_$s7SwiftUI5ImageV10systemName13variableValueACSS_SdSgtcfC", "_$encoreImageSystemVariable"},
    {"__availability_version_check", "_encore_availability_check"},
};
// Places for widgets that the compat library does not know, and one it does. They are only named to say where a widget is not wanted,
// which iOS 16 does not ask.
const std::map<std::string, std::string> kSamePlace = {
    {"_$s9WidgetKit0A8LocationV10lockScreenACvgZ", "_$s9WidgetKit0A8LocationV10homeScreenACvgZ"},
    {"_$s9WidgetKit0A8LocationV7standByACvgZ", "_$s9WidgetKit0A8LocationV7carPlayACvgZ"},
};
// SwiftUI.Section got a fourth field in iOS 17. The compat library has a type with that layout under a name of the same length.
const std::string kSection = "_$s7SwiftUI7SectionV", kNewSection = "_$s7EncoreX7SectionV";
const char *const kSectionType[] = {"Ma", "Mn", "yxq_q0_GAA4ViewA2aERzAaER_AaER0_rlMc", "A2A4ViewRzAaDR_AA05EmptyD0VRs0_rlE6header7contentACyxq_AFGx_q_yXEtcfC"};
const char *const kSectionCreate = "6create10isExpanded7content6header6footerACyxq_q0_GAA7BindingVySbGSg_q_xq0_tFZ";
// What the compat library has no counterpart of (EncoreSection.dylib).
const char *const kSectionMore[] = {"A2A4ViewRzAaDR_AaDR0_rlE6header6footer7contentACyxq_q0_Gx_q0_q_yXEtcfC",
                                    "A2A9EmptyViewVRszAA0E0R_AaFR0_rlE6footer7contentACyAEq_q0_Gq0__q_yXEtcfC"};

// swift-perception as a framework: it has to choose Observation like the app, which was built for iOS 17 without asking.
const std::set<std::string> kPerception = {"Perception", "PerceptionCore"};
bool containsPerception(const Bytes &d) {                    // swift-perception linked into this program
    return memmem(d.data(), d.size(), "\0_PerceptionRegistrar", 22) && memmem(d.data(), d.size(), "\0PerceptionCore", 16);
}

bool plainFunction(const std::string &name) {
    if (starts(name, "_OBJC_")) return false;
    if (starts(name, "_$s")) {
        for (const char *async : {"YaF", "YaK", "YaA"}) if (name.find(async) != std::string::npos) return false;
        for (const char *data : {"Mn", "Mp", "Mc", "MV", "VN", "ON", "CN", "WP", "Wl", "Tl", "Tq", "Tn", "QOMQ", "Mo", "MF", "Ml", "TL", "Tb", "Tu", "vM", "vr"})
            if (ends(name, data)) return false;
    }
    return true;
}

std::string mangledModule(const std::string &name) {
    if (!starts(name, "_$s")) return "";
    size_t i = 3; uint64_t n = 0;
    while (i < name.size() && isdigit((unsigned char)name[i])) { n = std::min<uint64_t>(n * 10 + (uint64_t)(name[i] - '0'), 1 << 20); i++; }
    if (i > 3) return name.substr(i, n);
    return name.size() > 3 && (name[3] == 's' || name[3] == 'S') ? "Swift" : "";
}

// Import ordinals only ever called through a stub, and those used at all (scripts/rewrite_app.py explains the scan).
void stubUse(const Bytes &d, std::set<uint32_t> &only, std::set<uint32_t> &used) {
    struct Section { uint64_t addr = 0, size = 0; uint32_t offset = 0; bool found = false; } got, stubs, text;
    eachCommand(d, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (cmd != LC_SEGMENT) return;
        for (uint32_t i = 0, n = load<uint32_t>(d, at + 64); i < n; i++) {
            uint64_t s = at + 72 + (uint64_t)i * 80; char sect[17] = {}, seg[17] = {};
            load<uint8_t>(d, s + 79);
            memcpy(sect, d.data() + s, 16); memcpy(seg, d.data() + s + 16, 16);
            Section found{load<uint64_t>(d, s + 32), load<uint64_t>(d, s + 40), load<uint32_t>(d, s + 48), true};
            if (!strcmp(sect, "__got")) got = found;
            else if (!strcmp(sect, "__stubs")) stubs = found;
            else if (!strcmp(sect, "__text") && !strcmp(seg, "__TEXT")) text = found;
        }
    });
    if (!got.found || !stubs.found || !text.found) return;
    const int64_t slots = (int64_t)(got.size / 8);
    auto inside = [&](uint64_t offset, uint64_t size) { if (offset > d.size() || size > d.size() - offset) fail("section outside the file"); };
    inside(got.offset, (uint64_t)slots * 8); inside(stubs.offset, stubs.size / 12 * 12); inside(text.offset, text.size / 4 * 4);
    auto word = [&](uint64_t offset) { uint32_t v; memcpy(&v, d.data() + offset, 4); return v; };
    auto slotOf = [&](uint32_t adrp, uint32_t ldr, int64_t pc) {
        int64_t imm = (int64_t)(((adrp >> 5) & 0x7ffff) << 2 | ((adrp >> 29) & 3)) << 12;
        if (imm & (1LL << 32)) imm -= 1LL << 33;
        int64_t byte = (pc & ~0xfffLL) + imm + (int64_t)((ldr >> 10) & 0xfff) * 8 - (int64_t)got.addr;
        return byte >= 0 ? byte / 8 : -((-byte + 7) / 8);
    };
    std::set<int64_t> called, direct;
    for (uint64_t i = 0; i < stubs.size / 12; i++) {         // adrp x16, page; ldr x16, [x16, #off]; br x16
        uint32_t a = word(stubs.offset + i * 12), l = word(stubs.offset + i * 12 + 4);
        if ((a & 0x9f00001f) == 0x90000010 && (l & 0xffc003ff) == 0xf9400210) called.insert(slotOf(a, l, (int64_t)(stubs.addr + i * 12)));
    }
    const uint64_t words = text.size / 4;
    for (uint64_t i = 0; i + 8 < words; i++) {
        uint32_t a = word(text.offset + i * 4);
        if ((a & 0x9f000000) != 0x90000000) continue;
        for (uint64_t k = 1; k < 9; k++) {
            uint32_t n = word(text.offset + (i + k) * 4);
            if ((n & 0xffc00000) != 0xf9400000 || ((n >> 5) & 31) != (a & 31)) continue;
            int64_t slot = slotOf(a, n, (int64_t)(text.addr + i * 4));
            if (slot >= 0 && slot < slots) direct.insert(slot);
        }
    }
    auto note = [&](int64_t slot, bool isCalled) {
        if (slot < 0 || slot >= slots) return;
        uint64_t raw = load<uint64_t>(d, got.offset + (uint64_t)slot * 8);
        if (!(raw >> 63)) return;
        uint32_t ordinal = raw & 0xffffff;
        used.insert(ordinal);
        if (isCalled && !direct.count(slot)) only.insert(ordinal);
    };
    for (int64_t s : called) note(s, true);
    for (int64_t s : direct) note(s, false);
}

} // namespace

// The compat library reads an app's imports when it starts, and only knows the smallest of the three formats. Linkers use the largest
// one for a program with a few imports that have a large addend, as Goodnotes, which then got none of what is supplied at launch.
// The table is written again in the small format where nothing is lost by it. Otherwise nothing changes, and this is false.
bool encore_simplify_imports(Bytes &d) {
    uint64_t fixups = 0, base = 0, symtab = 0; bool based = false;
    struct Segment { uint64_t address, offset, size; }; std::vector<Segment> segments;
    eachCommand(d, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (cmd == LC_CHAINED) fixups = load<uint32_t>(d, at + 8);
        else if (cmd == LC_SYMBOLS) symtab = at;
        else if (cmd == LC_SEGMENT) {
            segments.push_back({load<uint64_t>(d, at + 24), load<uint64_t>(d, at + 40), load<uint64_t>(d, at + 48)});
            if (!based && !segments.back().offset && segments.back().size) { base = segments.back().address; based = true; }
        }
    });
    if (!fixups || !based) return false;
    const uint32_t startsAt = load<uint32_t>(d, fixups + 4), importsAt = load<uint32_t>(d, fixups + 8), namesAt = load<uint32_t>(d, fixups + 12);
    const uint32_t count = load<uint32_t>(d, fixups + 16), format = load<uint32_t>(d, fixups + 20);
    if (format != 2 && format != 3) return false;
    const uint64_t size = format == 3 ? 16 : 8, table = fixups + importsAt;
    if (importsAt + count * size > namesAt || table + count * size > d.size()) return false;

    std::vector<uint32_t> small(count); std::map<uint32_t, uint64_t> addends;
    for (uint32_t i = 0; i < count; i++) {
        const uint64_t at = table + i * size; uint32_t library, weak; uint64_t name, addend;
        if (format == 3) {
            uint64_t v = load<uint64_t>(d, at); library = v & 0xFFFF; weak = v >> 16 & 1; name = v >> 32; addend = load<uint64_t>(d, at + 8);
            if (library > 0xF0 && library < 0xFFF0) return false;       // the highest ones are special: -1, -2, -3
        } else {
            uint32_t v = load<uint32_t>(d, at); library = v & 0xFF; weak = v >> 8 & 1; name = v >> 9;
            addend = (uint64_t)(int64_t)load<int32_t>(d, at + 4);
        }
        if (name >> 23) return false;
        small[i] = (library & 0xFF) | weak << 8 | (uint32_t)name << 9;
        if (addend) addends[i] = addend;
    }

    // An addend moves to the places that use it. They have room for up to 255. The names of C++ types have a mark in their highest
    // bit; the program has these names itself, so such a place can point there, and a pointer has room for that byte.
    std::vector<std::pair<uint64_t, uint64_t>> places;
    if (!addends.empty()) {
        std::map<std::string, uint64_t> own;
        for (auto &a : addends) if (!(a.second << 8)) own[cstring(d, fixups + namesAt + (small[a.first] >> 9))] = 0;
        if (!own.empty() && symtab) {
            const uint64_t list = load<uint32_t>(d, symtab + 8), strings = load<uint32_t>(d, symtab + 16);
            for (uint32_t i = 0, n = load<uint32_t>(d, symtab + 12); i < n; i++) {
                const uint64_t s = list + (uint64_t)i * 16; const uint8_t type = load<uint8_t>(d, s + 4);
                if ((type & 0xe0) || (type & 0x10) || !(type & 1) || (type & 0x0e) != 0x0e) continue;
                const uint64_t name = strings + load<uint32_t>(d, s);
                if (name + 6 > d.size() || memcmp(d.data() + name, "__ZTS", 5)) continue;
                auto it = own.find(cstring(d, name));
                if (it != own.end()) it->second = load<uint64_t>(d, s + 8);
            }
        }
        const uint64_t starts = fixups + startsAt;
        for (uint32_t i = 0, n = load<uint32_t>(d, starts); i < n; i++) {
            const uint32_t info = load<uint32_t>(d, starts + 4 + (uint64_t)i * 4);
            if (!info) continue;
            if (i >= segments.size()) return false;
            const uint64_t at = starts + info; const uint16_t page = load<uint16_t>(d, at + 4), kind = load<uint16_t>(d, at + 6);
            if (kind != 2 && kind != 6) return false;                   // DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET
            for (uint32_t p = 0, pages = load<uint16_t>(d, at + 20); p < pages; p++) {
                const uint16_t first = load<uint16_t>(d, at + 22 + (uint64_t)p * 2);
                if (first == 0xFFFF) continue;
                if (first & 0x8000) return false;
                for (uint64_t slot = segments[i].offset + (uint64_t)p * page + first;;) {
                    const uint64_t v = load<uint64_t>(d, slot), next = v >> 51 & 0xFFF;
                    if (auto it = v >> 63 ? addends.find(v & 0xFFFFFF) : addends.end(); it != addends.end()) {
                        const uint64_t sum = it->second + (v >> 24 & 0xFF);
                        if (sum <= 0xFF) places.push_back({slot, (v & ~0xFF000000ULL) | sum << 24});
                        else {
                            auto name = own.find(cstring(d, fixups + namesAt + (small[it->first] >> 9)));
                            if (sum << 8 || name == own.end() || name->second < base) return false;
                            const uint64_t target = kind == 6 ? name->second - base : name->second;
                            if (target >> 36) return false;
                            places.push_back({slot, target | sum >> 56 << 36 | next << 51});
                        }
                    }
                    if (!next) break;
                    slot += next * 4;
                }
            }
        }
    }
    for (auto &p : places) store<uint64_t>(d, p.first, p.second);
    memset(d.data() + table, 0, count * size);
    for (uint32_t i = 0; i < count; i++) store<uint32_t>(d, table + (uint64_t)i * 4, small[i]);
    store<uint32_t>(d, fixups + 20, 1);
    return true;
}

// Code built for iOS 17 and later has the four fields of its Section compiled in, and stops when the system's type has another size.
// All of an image's uses have to name the same type. This is decided here, where every one of them is known.
bool encore_replace_section(Bytes &d, const std::unordered_set<std::string> &compatExports, const std::string &compatLeaf,
                            const std::string &more, bool &usesMore) {
    ImportTable t = encore_parse_imports(d); uint32_t minimum = 0, compat = 0;
    eachCommand(d, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (cmd == 0x32) minimum = load<uint32_t>(d, at + 12);          // LC_BUILD_VERSION
        else if (cmd == 0x25) minimum = load<uint32_t>(d, at + 8);      // LC_VERSION_MIN_IPHONEOS
    });
    for (size_t i = 0; i < t.libraries.size(); i++) {
        if (encore_library_leaf(t.libraries[i]) == compatLeaf) compat = (uint32_t)i + 1;
        if (t.libraries[i] == more) usesMore = true;                    // by an earlier run
    }
    if (minimum < 17 << 16 || !compat) return false;
    for (const char *s : kSectionType) if (!compatExports.count(kNewSection + s)) return false;
    std::vector<std::pair<Import *, bool>> uses; bool needs = false;
    for (auto &e : t.entries) {
        if (!starts(e.name, kSection.c_str())) continue;
        const std::string rest = e.name.substr(kSection.size()); bool known = rest == kSectionCreate, extra = false;
        for (const char *s : kSectionType) known |= rest == s;
        for (const char *s : kSectionMore) extra |= rest == s;
        if (extra && compatExports.count(kNewSection + rest)) { known = true; extra = false; }
        if (!known && !extra) continue;
        uses.push_back({&e, extra}); needs |= extra;
        for (auto &o : t.entries) if (o.nameOffset > e.nameOffset && o.nameOffset <= e.nameOffset + e.name.size()) return false;
    }
    if (uses.empty()) return false;
    uint32_t library = 0;
    if (needs) {
        Bytes with = encore_add_weak_library(d, more);
        ImportTable now = encore_parse_imports(with);
        for (size_t i = 0; i < now.libraries.size(); i++) if (now.libraries[i] == more) library = (uint32_t)i + 1;
        if (!library || (library > 0xF0 && t.entries[0].format != 3)) return false;
        d = std::move(with); usesMore = true;
    }
    for (auto &u : uses) {
        memcpy(d.data() + u.first->nameOffset, kNewSection.data(), kNewSection.size());
        setOrdinal(d, *u.first, u.second ? library : compat);
    }
    return true;
}

// An import with nothing behind it is an address of 0. Apps ask before they use what is newer than their own minimum, but not for the rest,
// so a call to that has to arrive somewhere. `present`: what the other embedded libraries have. `better`: of these, what `path` has to replace.
int encore_fill_gaps(Bytes &d, const std::unordered_set<std::string> &offered, const std::unordered_set<std::string> &present,
                     const std::unordered_set<std::string> &better, const std::string &path, ExportSource &sys, bool &uses) {
    static const std::string newer = "$NEWLAPACK";
    ImportTable t = encore_parse_imports(d); std::vector<Import *> ours; int filled = 0;
    for (auto &l : t.libraries) uses |= l == path;           // by an earlier run
    for (auto &e : t.entries) {
        if (e.library.empty() || e.library == path) continue;
        if (better.count(e.name) && offered.count(e.name)) { ours.push_back(&e); continue; }
        if (present.count(e.name)) continue;
        const bool system = isSystem(e.library), listed = system && sys.listed(e.library);
        if (listed ? sys.has(e.library, e.name) : !e.weak) continue;
        if (offered.count(e.name)) { ours.push_back(&e); continue; }
        if (!system || !ends(e.name, newer.c_str())) continue;
        const std::string base = e.name.substr(0, e.name.size() - newer.size());
        const std::string old = sys.has(e.library, base + "_") ? base + "_" : sys.has(e.library, base) ? base : "";
        bool shared = old.empty();                           // a name can be the end of another one
        for (auto &o : t.entries) shared |= o.nameOffset > e.nameOffset && o.nameOffset <= e.nameOffset + e.name.size();
        for (auto &o : t.entries) shared |= o.nameOffset < e.nameOffset && o.nameOffset + o.name.size() >= e.nameOffset;
        if (shared) continue;
        memset(d.data() + e.nameOffset, 0, e.name.size()); memcpy(d.data() + e.nameOffset, old.data(), old.size()); filled++;
    }
    if (ours.empty()) return filled;
    Bytes with = encore_add_weak_library(d, path);
    ImportTable now = encore_parse_imports(with); uint32_t library = 0;
    for (size_t i = 0; i < now.libraries.size(); i++) if (now.libraries[i] == path) library = (uint32_t)i + 1;
    if (!library || (library > 0xF0 && t.entries[0].format != 3)) return filled;
    d = std::move(with); uses = true;
    for (auto *e : ours) { setOrdinal(d, *e, library); if (!e->weak) setWeak(d, *e, true); filled++; }
    return filled;
}

std::string encore_library_leaf(const std::string &path) {
    std::string b = path.substr(path.rfind('/') + 1);
    if (ends(b, ".dylib")) { b.resize(b.size() - 6); b = b.substr(0, b.find('.')); }
    return b;
}

bool encore_is_macho(const Bytes &d) { return d.size() >= 32 && load<uint32_t>(d, 0) == MAGIC; }

bool encore_is_encrypted(const Bytes &d) {
    bool yes = false;
    eachCommand(d, [&](uint32_t cmd, uint32_t, uint64_t at) { if (cmd == 0x21 || cmd == 0x2C) yes = load<uint32_t>(d, at + 16) != 0; });
    return yes;
}

ImportTable encore_parse_imports(const Bytes &d) {
    if (load<uint32_t>(d, 0) != MAGIC) fail("not a thin arm64 Mach-O");
    ImportTable t; uint64_t fixups = 0;
    eachCommand(d, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (isLoad(cmd)) t.libraries.push_back(cstring(d, at + load<uint32_t>(d, at + 8)));
        else if (cmd == LC_CHAINED) fixups = load<uint32_t>(d, at + 8);
    });
    if (!fixups) fail("no LC_DYLD_CHAINED_FIXUPS");
    uint64_t imports = fixups + load<uint32_t>(d, fixups + 8), symbols = fixups + load<uint32_t>(d, fixups + 12);
    uint32_t count = load<uint32_t>(d, fixups + 16), format = load<uint32_t>(d, fixups + 20);
    if (format < 1 || format > 3) fail("unknown import format");
    t.entries.reserve(count);
    for (uint32_t i = 0; i < count; i++) {
        Import e; e.format = (int)format; uint64_t name;
        if (format == 3) {
            e.entryOffset = imports + (uint64_t)i * 16;
            uint64_t v = load<uint64_t>(d, e.entryOffset);
            e.ordinal = v & 0xFFFF; e.weak = v >> 16 & 1; name = v >> 32;
        } else {
            e.entryOffset = imports + (uint64_t)i * (format == 2 ? 8 : 4);
            uint32_t v = load<uint32_t>(d, e.entryOffset);
            e.ordinal = v & 0xFF; e.weak = v >> 8 & 1; name = v >> 9;
        }
        e.nameOffset = symbols + name; e.name = cstring(d, e.nameOffset);
        if (e.ordinal >= 1 && e.ordinal <= t.libraries.size()) e.library = t.libraries[e.ordinal - 1];
        t.entries.push_back(std::move(e));
    }
    return t;
}

void encore_read_library(const Bytes &d, std::unordered_set<std::string> &exports, std::vector<std::string> &reexports) {
    eachCommand(d, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (cmd == LC_REEXPORT) reexports.push_back(cstring(d, at + load<uint32_t>(d, at + 8)));
        if (cmd != LC_SYMBOLS) return;
        uint64_t table = load<uint32_t>(d, at + 8), strings = load<uint32_t>(d, at + 16);
        for (uint32_t i = 0, n = load<uint32_t>(d, at + 12); i < n; i++) {
            uint64_t s = table + (uint64_t)i * 16; uint8_t type = load<uint8_t>(d, s + 4);
            // External, defined, and neither a debugging entry nor private.
            if ((type & 0xe0) || (type & 0x10) || !(type & 1) || !(type & 0x0e)) continue;
            exports.insert(cstring(d, strings + load<uint32_t>(d, s)));
        }
    });
}

Bytes encore_rewrite_macho(const Bytes &original, const RewriteSettings &S, const Findings &found, ExportSource &sys, bool widget,
                           RewriteReport &report) {
    encore_parse_imports(original);                          // whether it can be rewritten at all
    if (encore_is_encrypted(original)) fail("still encrypted");
    Bytes data = original;
    report.simplified = encore_simplify_imports(data);
    ImportTable info = encore_parse_imports(data);
    const std::vector<std::string> libs = info.libraries;
    const uint32_t ncmds = load<uint32_t>(data, 16), sizeofcmds = load<uint32_t>(data, 20);

    auto inExports = [&](const std::string &n) { return S.compatExports.count(n) != 0; };
    auto known = [](const std::map<std::string, std::unordered_set<std::string>> &m, const std::string &leaf, const std::string &n) {
        auto it = m.find(leaf); return it != m.end() && it->second.count(n);
    };
    auto reexported = [&](const std::string &n) {
        for (auto &p : S.reexportedLibraries) if (sys.has(p, n)) return true;
        return false;
    };
    std::set<std::string> reexportOverlays;
    for (auto &p : S.reexportedLibraries) { std::string leaf = overlayLeaf(p); if (!leaf.empty()) reexportOverlays.insert(leaf); }

    auto absentFramework = [&](const std::string &path) { return starts(path, "/System/Library/Frameworks/") && !sys.ships(path); };

    uint64_t firstData = 0;
    eachCommand(original, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (cmd == LC_SEGMENT) {
            char name[17] = {}; memcpy(name, original.data() + at + 8, 16);
            uint32_t flags = load<uint32_t>(original, at + 68);
            if (!strcmp(name, "__DATA_CONST") && flags & READ_ONLY) store<uint32_t>(data, at + 68, flags & ~READ_ONLY);
            auto note = [&](uint64_t offset) { if (offset && (!firstData || offset < firstData)) firstData = offset; };
            note(load<uint64_t>(original, at + 40));
            for (uint32_t i = 0, n = load<uint32_t>(original, at + 64); i < n; i++) note(load<uint32_t>(original, at + 72 + (uint64_t)i * 80 + 48));
        } else if (cmd == LC_DYLIB) {
            std::string path = cstring(original, at + load<uint32_t>(original, at + 8));
            bool weak = starts(path, "/usr/lib/encore-");
            // A system library iOS 16 does not ship would stop dyld; its imports are redirected or weak below.
            if (starts(path, "/System/Library/") || starts(path, "/usr/lib/swift/"))
                weak |= absentFramework(path) || found.unavailable.count(encore_library_leaf(path));
            if (weak) store<uint32_t>(data, at, LC_WEAK);
        }
    });

    auto linked = [&](const Import &e) { return e.ordinal >= 1 && e.ordinal <= libs.size(); };
    auto inOverlay = [&](const std::string &leaf, const std::string &n) {
        if (known(found.overlay, leaf, n)) return true;
        return sys.has("/usr/lib/swift/libswift" + leaf + ".dylib", n) &&
               !sys.has("/System/Library/Frameworks/" + leaf + ".framework/" + leaf, n);
    };
    auto missingHere = [&](const Import &e, const std::string &leaf, bool overlay) {
        const std::string &path = e.library, &n = e.name;
        if (overlay || absentFramework(path) || kUnmapped.count(leaf) || known(found.missing, leaf, n) || S.catalog.count(leaf + "\t" + n)) return true;
        return (starts(path, "/System/Library/") || starts(path, "/usr/lib/swift/")) && sys.listed(path) && !sys.has(path, n) &&
               !S.splitOverlaySymbols.count(n);
    };
    // A symbol its iOS 16 library lacks but a Swift overlay exports: newer systems moved overlay code into frameworks.
    auto movedProvider = [&](const Import &e) -> std::string {
        const std::string &path = e.library, &n = e.name;
        if (path == S.compatPath || !isSystem(path) || inExports(n)) return "";
        if (sys.listed(path) ? sys.has(path, n) : !known(found.missing, encore_library_leaf(path), n)) return "";
        // iOS 18 split SwiftUI in two. Xcode links the half through the whole, other tools name it directly.
        if (encore_library_leaf(path) == "SwiftUICore" && sys.has(kSwiftUI, n)) return kSwiftUI;
        if (starts(n, "_$s")) for (auto &o : sys.overlays()) if (sys.has(o, n)) return o;
        return "";
    };
    // Patched by an older version, whose library had what this one leaves to iOS 16: the library that has it.
    auto returnedTo = [&](const Import &e) -> std::string {
        const std::string &n = e.name;
        if (e.library != S.compatPath || inExports(n) || reexported(n)) return "";
        for (auto &l : libs) if (l != S.compatPath && sys.has(l, n)) return l;
        for (auto &o : found.overlay) if (o.second.count(n)) return "/usr/lib/swift/libswift" + o.first + ".dylib";
        if (starts(n, "_$s")) for (auto &o : sys.overlays()) if (sys.has(o, n)) return o;
        return "";
    };
    bool needsSwiftUI = false;

    std::set<std::string> directOverlays;
    std::unordered_set<std::string> forced = S.forced;
    for (auto &e : info.entries) {
        if (!linked(e)) continue;
        if (!e.weak && !(forced.count(e.name) && inExports(e.name))) {
            std::string leaf = encore_library_leaf(e.library);
            if (inOverlay(leaf, e.name) && !inExports(e.name) && !reexportOverlays.count(leaf)) directOverlays.insert(leaf);
        }
        std::string moved = movedProvider(e);
        if (moved.empty() && !overlayLeaf(returnedTo(e)).empty()) moved = returnedTo(e);
        if (moved == kSwiftUI) needsSwiftUI = true;
        else if (!moved.empty() && !reexportOverlays.count(overlayLeaf(moved))) directOverlays.insert(overlayLeaf(moved));
    }

    std::vector<std::string> wanted = {S.compatPath}, added;
    for (auto &leaf : directOverlays) wanted.push_back("/usr/lib/swift/libswift" + leaf + ".dylib");
    if (needsSwiftUI) wanted.push_back(kSwiftUI);
    std::map<std::string, uint32_t> ordinalOf;
    for (size_t i = 0; i < libs.size(); i++) ordinalOf.emplace(libs[i], (uint32_t)i + 1);
    for (auto &path : wanted) if (ordinalOf.emplace(path, (uint32_t)(libs.size() + added.size() + 1)).second) added.push_back(path);
    const uint32_t compat = ordinalOf[S.compatPath];
    if (compat > 65535) fail("too many libraries");

    Bytes block;
    for (auto &path : added) {
        uint32_t size = (uint32_t)((24 + path.size() + 1 + 7) & ~7ULL); size_t at = block.size();
        block.resize(at + size);
        store<uint32_t>(block, at, LC_DYLIB); store<uint32_t>(block, at + 4, size); store<uint32_t>(block, at + 8, 24);
        memcpy(block.data() + at + 24, path.data(), path.size());
    }
    if (!block.empty()) {
        uint64_t end = 32 + (uint64_t)sizeofcmds;
        if ((firstData && end + block.size() > firstData) || end + block.size() > data.size()) fail("no header room for LC_LOAD_DYLIB");
        memcpy(data.data() + end, block.data(), block.size());
        store<uint32_t>(data, 16, ncmds + (uint32_t)added.size()); store<uint32_t>(data, 20, sizeofcmds + (uint32_t)block.size());
        report.addedLibrary = true;
    }

    std::string own;                                         // this library's own name
    eachCommand(original, [&](uint32_t cmd, uint32_t, uint64_t at) { if (cmd == LC_ID) own = encore_library_leaf(cstring(original, at + load<uint32_t>(original, at + 8))); });
    for (auto &e : info.entries) {
        auto it = kRenamed.find(e.name);
        if (it == kRenamed.end()) {
            it = kSamePlace.find(e.name);
            if (it == kSamePlace.end() || inExports(e.name)) continue;
        }
        std::string replacement = it->second;
        // An app on iOS 16's SwiftUI told that its minimum is available would reach newer SwiftUI that is not there.
        if (e.name == "__availability_version_check" && !widget) {
            if (kPerception.count(own)) replacement = "_encore_observation_check";
            else if (containsPerception(original)) replacement = "_encore_perception_check";
            else continue;
        }
        if (!inExports(replacement)) continue;
        memset(data.data() + e.nameOffset, 0, e.name.size());
        memcpy(data.data() + e.nameOffset, replacement.data(), replacement.size());
        e.name = replacement; forced.insert(e.name);
    }

    // Base names of async function pointers (...Tu). A missing one left NULL crashes the caller
    // before any feature guard, so both it and the function it names go to a generic nil stub.
    std::set<std::string> tuBases;
    for (auto &e : info.entries) if (ends(e.name, "Tu")) tuBases.insert(e.name.substr(0, e.name.size() - 2));

    auto overlayOrdinal = [&](const std::string &path) { return reexportOverlays.count(overlayLeaf(path)) ? compat : ordinalOf.at(path); };
    for (auto &e : info.entries) {
        if (!linked(e)) continue;
        const std::string leaf = encore_library_leaf(e.library); const std::string &n = e.name;
        if (kSplitOverlays.count(leaf) && S.splitOverlaySymbols.count(n)) { if (e.weak) setWeak(data, e, false); continue; }
        if (std::string back = returnedTo(e); !back.empty()) { setOrdinal(data, e, overlayLeaf(back).empty() ? ordinalOf.at(back) : overlayOrdinal(back)); continue; }
        if (e.weak) {
            if (e.library != S.compatPath && isSystem(e.library) && inExports(n) && !sys.has(e.library, n)) { setOrdinal(data, e, compat); report.redirected++; }
            else { std::string moved = movedProvider(e); if (!moved.empty()) { setOrdinal(data, e, overlayOrdinal(moved)); report.redirected++; } }
            continue;
        }
        if (e.library == S.compatPath && !inExports(n) && !reexported(n)) {     // from an older compat library
            setWeak(data, e, true);
            continue;
        }
        if (forced.count(n) && inExports(n)) { setOrdinal(data, e, compat); report.redirected++; continue; }
        bool overlay = inOverlay(leaf, n);
        if (!missingHere(e, leaf, overlay)) continue;
        if (inExports(n)) { setOrdinal(data, e, compat); report.redirected++; continue; }
        if (overlay) { setOrdinal(data, e, overlayOrdinal("/usr/lib/swift/libswift" + leaf + ".dylib")); report.redirected++; continue; }
        std::string moved = movedProvider(e);
        if (!moved.empty()) { setOrdinal(data, e, overlayOrdinal(moved)); report.redirected++; continue; }
        // Async function pointer / its async function, missing on iOS 16: NULL is fatal (the caller reads the
        // pointer's context size at offset 4 and tail-calls it), so point them at a generic nil-returning stub.
        if (ends(n, "Tu") && inExports("_encore_async_fp_stub") && n.size() >= 21) {
            const std::string rep = "_encore_async_fp_stub";
            memset(data.data() + e.nameOffset, 0, e.name.size());
            memcpy(data.data() + e.nameOffset, rep.data(), rep.size());
            e.name = rep; setOrdinal(data, e, compat); report.redirected++; continue;
        }
        if (tuBases.count(n) && inExports("_encore_async_stub") && n.size() >= 18) {
            const std::string rep = "_encore_async_stub";
            memset(data.data() + e.nameOffset, 0, e.name.size());
            memcpy(data.data() + e.nameOffset, rep.data(), rep.size());
            e.name = rep; setOrdinal(data, e, compat); report.redirected++; continue;
        }
        setWeak(data, e, true); report.weakened++;           // nothing provides it: NULL instead of stopping dyld
    }

    // Missing functions that are only called get a zero-returning stand-in: bound to the compat library, which does not
    // export them, they stay NULL and shims/mobile/MissingFunctions.c fills the slot.
    try {
        ImportTable now = encore_parse_imports(data);
        std::map<std::string, uint32_t> byLeaf;
        for (size_t i = 0; i < now.libraries.size(); i++) byLeaf.emplace(encore_library_leaf(now.libraries[i]), (uint32_t)i + 1);
        for (auto &e : now.entries) {                        // undo an earlier run's
            if (!e.weak || e.ordinal != compat || !starts(e.name, "_$s") || inExports(e.name) || reexported(e.name)) continue;
            std::string module = mangledModule(e.name);
            auto it = module.empty() ? byLeaf.end() : byLeaf.find(module);
            if (it == byLeaf.end()) it = byLeaf.find("libswift" + module);
            if (it != byLeaf.end() && it->second != compat) setOrdinal(data, e, it->second);
        }
        now = encore_parse_imports(data);
        std::vector<uint32_t> candidates;
        for (uint32_t i = 0; i < now.entries.size(); i++) {
            auto &e = now.entries[i];
            if (!e.weak || e.ordinal == compat || e.ordinal < 1 || e.ordinal > now.libraries.size() || !isSystem(e.library)) continue;
            if (!plainFunction(e.name) || !kStandInModules.count(mangledModule(e.name)) || inExports(e.name)) continue;
            bool absent = sys.listed(e.library) ? !sys.has(e.library, e.name) : known(found.missing, encore_library_leaf(e.library), e.name);
            if (absent && !reexported(e.name)) candidates.push_back(i);
        }
        if (!candidates.empty()) {
            std::set<uint32_t> only, used;
            stubUse(data, only, used);
            for (uint32_t i : candidates) if (only.count(i) || (starts(now.entries[i].name, "_$s") && used.count(i))) {
                setOrdinal(data, now.entries[i], compat); report.standIns++;
            }
        }
    } catch (const std::runtime_error &) {}                  // leave those imports as they are
    return data;
}

Bytes encore_move_libraries(const Bytes &original, const std::map<std::string, std::string> &paths, std::set<std::string> &moved) {
    if (load<uint32_t>(original, 0) != MAGIC) fail("not a thin arm64 Mach-O");
    const uint64_t oldEnd = 32 + (uint64_t)load<uint32_t>(original, 20);
    uint64_t firstData = original.size();
    Bytes commands; std::set<std::string> found;
    eachCommand(original, [&](uint32_t cmd, uint32_t size, uint64_t at) {
        if (at + size > oldEnd || oldEnd > original.size()) fail("bad load command");
        const size_t to = commands.size();
        if (cmd == LC_SEGMENT) {
            auto note = [&](uint64_t offset) { if (offset) firstData = std::min(firstData, offset); };
            note(load<uint64_t>(original, at + 40));
            for (uint32_t i = 0, n = load<uint32_t>(original, at + 64); i < n; i++) note(load<uint32_t>(original, at + 72 + (uint64_t)i * 80 + 48));
        }
        if (isLoad(cmd)) {
            const uint32_t name = load<uint32_t>(original, at + 8);     // what is before the name is kept: newer linkers have flags there
            if (name < 24 || name >= size) fail("bad load command");
            auto it = paths.find(cstring(original, at + name));
            if (it != paths.end()) {
                const uint32_t grown = (uint32_t)((name + it->second.size() + 1 + 7) & ~7ULL);
                commands.resize(to + grown);
                memcpy(commands.data() + to, original.data() + at, name);
                store<uint32_t>(commands, to + 4, grown);
                memcpy(commands.data() + to + name, it->second.data(), it->second.size());
                found.insert(it->first);
                return;
            }
        }
        commands.insert(commands.end(), original.begin() + (ptrdiff_t)at, original.begin() + (ptrdiff_t)(at + size));
    });
    if (found.empty()) return original;
    if (32 + commands.size() > firstData) fail("no header room for the libraries' new paths");
    Bytes data = original;
    memset(data.data() + 32, 0, std::max<uint64_t>(oldEnd - 32, commands.size()));
    memcpy(data.data() + 32, commands.data(), commands.size());
    store<uint32_t>(data, 20, (uint32_t)commands.size());
    moved.insert(found.begin(), found.end());
    return data;
}

Bytes encore_add_weak_library(const Bytes &original, const std::string &path) {
    if (load<uint32_t>(original, 0) != MAGIC) fail("not a thin arm64 Mach-O");
    const uint64_t end = 32 + (uint64_t)load<uint32_t>(original, 20);
    uint64_t firstData = original.size(); bool there = false;
    eachCommand(original, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (isLoad(cmd)) there |= cstring(original, at + load<uint32_t>(original, at + 8)) == path;
        if (cmd != LC_SEGMENT) return;
        auto note = [&](uint64_t offset) { if (offset) firstData = std::min(firstData, offset); };
        note(load<uint64_t>(original, at + 40));
        for (uint32_t i = 0, n = load<uint32_t>(original, at + 64); i < n; i++) note(load<uint32_t>(original, at + 72 + (uint64_t)i * 80 + 48));
    });
    if (there) return original;
    const uint32_t size = (uint32_t)((24 + path.size() + 1 + 7) & ~7ULL);
    if (end + size > firstData) fail("no header room for another library");
    Bytes data = original;
    memset(data.data() + end, 0, size);
    store<uint32_t>(data, end, LC_WEAK); store<uint32_t>(data, end + 4, size); store<uint32_t>(data, end + 8, 24);
    memcpy(data.data() + end + 24, path.data(), path.size());
    store<uint32_t>(data, 16, load<uint32_t>(original, 16) + 1); store<uint32_t>(data, 20, (uint32_t)(end - 32) + size);
    return data;
}

// ActivityKit became a public framework in iOS 16.1. Before that the same library is there as a private one, and apps name a path
// that does not exist: every call to it went to address 0 (Muse, Grok).
std::string encore_present_path(const std::string &path, ExportSource &sys) {
    static const std::map<std::string, std::string> earlier = {
        {"/System/Library/Frameworks/ActivityKit.framework/ActivityKit", "/System/Library/PrivateFrameworks/ActivityKit.framework/ActivityKit"},
    };
    auto it = earlier.find(path);
    return it != earlier.end() && !sys.ships(path) && sys.ships(it->second) ? it->second : path;
}

Bytes encore_present_libraries(const Bytes &original, ExportSource &sys, bool &changed) {
    std::map<std::string, std::string> paths; std::set<std::string> moved;
    eachCommand(original, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (!isLoad(cmd)) return;
        std::string path = cstring(original, at + load<uint32_t>(original, at + 8)), present = encore_present_path(path, sys);
        if (present != path) paths[path] = present;
    });
    changed = !paths.empty();
    return changed ? encore_move_libraries(original, paths, moved) : original;
}

bool encore_requires(const Bytes &d, const std::map<std::string, std::string> &paths) {
    bool yes = false;
    eachCommand(d, [&](uint32_t cmd, uint32_t, uint64_t at) {
        if (isLoad(cmd) && cmd != LC_WEAK && cmd != LC_LAZY) yes |= paths.count(cstring(d, at + load<uint32_t>(d, at + 8))) != 0;
    });
    return yes;
}

bool encore_needs_rewrite(const Bytes &original, const RewriteSettings &S, const Findings &found, ExportSource &sys) {
    ImportTable info;
    try { info = encore_parse_imports(original); } catch (const std::runtime_error &) { return false; }   // classic binds: untouched
    auto known = [](const std::map<std::string, std::unordered_set<std::string>> &m, const std::string &leaf, const std::string &n) {
        auto it = m.find(leaf); return it != m.end() && it->second.count(n) != 0;
    };
    for (auto &e : info.entries) {
        if (e.weak || e.ordinal < 1 || e.ordinal > info.libraries.size() || !isSystem(e.library)) continue;
        const std::string leaf = encore_library_leaf(e.library), &n = e.name;
        if (S.splitOverlaySymbols.count(n)) continue;
        // A strong system import absent on iOS 16 (or named by the probe/catalog) aborts dyld unless rewritten.
        if (known(found.missing, leaf, n) || S.catalog.count(leaf + "\t" + n) ||
            (sys.listed(e.library) && !sys.has(e.library, n)))
            return true;
    }
    return false;
}
