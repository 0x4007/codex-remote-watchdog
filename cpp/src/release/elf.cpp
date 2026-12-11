#include "internal.hpp"

#include <map>

namespace watchdog::platform::release_detail {
namespace {

constexpr std::size_t ELF_HEADER = 64;
constexpr std::size_t PROGRAM_HEADER = 56;
constexpr std::size_t DYNAMIC_ENTRY = 16;
constexpr std::size_t MAX_PROGRAM_HEADERS = 1024;
constexpr std::size_t MAX_DYNAMIC_ENTRIES = 65536;
constexpr std::size_t MAX_VERSION_NEEDS = 1024;
constexpr std::size_t MAX_VERSION_AUX = 128;
constexpr std::size_t MAX_NEEDED = 64;
constexpr std::size_t MAX_STRING = 4096;

constexpr std::uint32_t PT_LOAD = 1;
constexpr std::uint32_t PT_DYNAMIC = 2;
constexpr std::uint32_t PT_INTERP = 3;
constexpr std::uint64_t DT_NULL = 0;
constexpr std::uint64_t DT_NEEDED = 1;
constexpr std::uint64_t DT_STRTAB = 5;
constexpr std::uint64_t DT_STRSZ = 10;
constexpr std::uint64_t DT_RPATH = 15;
constexpr std::uint64_t DT_RUNPATH = 29;
constexpr std::uint64_t DT_VERNEED = 0x6fff'fffe;
constexpr std::uint64_t DT_VERNEEDNUM = 0x6fff'ffff;

struct Load {
    std::uint64_t offset;
    std::uint64_t address;
    std::uint64_t file_size;
};

struct ProgramHeaders {
    std::vector<Load> loads;
    std::optional<std::string> interpreter;
    Bytes dynamic;
};

struct DynamicTable {
    std::uint64_t string_offset;
    std::uint64_t string_size;
    std::vector<std::uint64_t> needed;
    std::vector<std::uint64_t> rpath;
    std::vector<std::uint64_t> runpath;
    std::optional<std::uint64_t> verneed;
    std::optional<std::uint64_t> verneednum;
};

ReleaseError abi_error(std::string_view detail) {
    return {ReleaseErrorKind::wrong_abi, "ELF: " + std::string(detail)};
}

bool overflows(std::uint64_t offset, std::uint64_t size) {
    return size > std::numeric_limits<std::uint64_t>::max() - offset;
}

Result<std::size_t> checked_end(std::uint64_t offset, std::uint64_t size, std::size_t limit,
                                std::string_view label) {
    if (overflows(offset, size)) {
        return abi_error(std::string(label) + " offset overflows");
    }
    if (offset + size > limit) {
        return abi_error(std::string(label) + " escapes the file");
    }
    return static_cast<std::size_t>(offset + size);
}

Result<std::string> read_interpreter(Bytes segment) {
    const auto end = std::ranges::find(segment, std::uint8_t{0});
    if (end == segment.end()) {
        return abi_error("interpreter is unterminated");
    }
    const auto length = static_cast<std::size_t>(end - segment.begin());
    if (length == 0 || length > MAX_STRING) {
        return abi_error("interpreter string is invalid");
    }
    const auto text = byte_text(segment.first(length));
    if (!core::valid_utf8(text)) {
        return abi_error("interpreter is not UTF-8");
    }
    return std::string(text);
}

Result<ProgramHeaders> read_program_headers(Bytes bytes) {
    const auto offset = little<std::uint64_t>(bytes, 32);
    const auto size = little<std::uint16_t>(bytes, 54);
    const auto count = little<std::uint16_t>(bytes, 56);
    if (size != PROGRAM_HEADER || count == 0 || count > MAX_PROGRAM_HEADERS) {
        return abi_error("program header table is invalid");
    }
    const auto end = checked_end(offset, count * PROGRAM_HEADER, bytes.size(), "program headers");
    if (!end) {
        return end.error();
    }
    ProgramHeaders headers;
    bool has_dynamic = false;
    for (std::size_t at = static_cast<std::size_t>(offset); at < *end; at += PROGRAM_HEADER) {
        const auto type = little<std::uint32_t>(bytes, at);
        const auto segment_offset = little<std::uint64_t>(bytes, at + 8);
        const auto address = little<std::uint64_t>(bytes, at + 16);
        const auto file_size = little<std::uint64_t>(bytes, at + 32);
        const auto segment_end = checked_end(segment_offset, file_size, bytes.size(), "segment");
        if (!segment_end) {
            return segment_end.error();
        }
        const auto segment = bytes.subspan(static_cast<std::size_t>(segment_offset),
                                           static_cast<std::size_t>(file_size));
        switch (type) {
        case PT_LOAD:
            headers.loads.push_back({segment_offset, address, file_size});
            break;
        case PT_INTERP: {
            if (headers.interpreter) {
                return abi_error("multiple PT_INTERP segments");
            }
            auto interpreter = read_interpreter(segment);
            if (!interpreter) {
                return interpreter.error();
            }
            headers.interpreter = std::move(*interpreter);
            break;
        }
        case PT_DYNAMIC:
            if (has_dynamic) {
                return abi_error("multiple PT_DYNAMIC segments");
            }
            headers.dynamic = segment;
            has_dynamic = true;
            break;
        default:
            break;
        }
    }
    if (!has_dynamic) {
        return abi_error("PT_DYNAMIC is absent");
    }
    return headers;
}

Result<DynamicTable> read_dynamic(Bytes table) {
    if (table.empty() || table.size() % DYNAMIC_ENTRY != 0) {
        return abi_error("dynamic table size is invalid");
    }
    if (table.size() / DYNAMIC_ENTRY > MAX_DYNAMIC_ENTRIES) {
        return abi_error("dynamic table is unbounded");
    }
    DynamicTable result{};
    std::optional<std::uint64_t> strtab;
    std::optional<std::uint64_t> strsz;
    for (std::size_t at = 0; at < table.size(); at += DYNAMIC_ENTRY) {
        const auto tag = little<std::uint64_t>(table, at);
        if (tag == DT_NULL) {
            break;
        }
        const auto value = little<std::uint64_t>(table, at + 8);
        switch (tag) {
        case DT_NEEDED:
            if (result.needed.size() >= MAX_NEEDED) {
                return abi_error("too many DT_NEEDED entries");
            }
            result.needed.push_back(value);
            break;
        case DT_STRTAB: strtab = value; break;
        case DT_STRSZ: strsz = value; break;
        case DT_RPATH: result.rpath.push_back(value); break;
        case DT_RUNPATH: result.runpath.push_back(value); break;
        case DT_VERNEED: result.verneed = value; break;
        case DT_VERNEEDNUM: result.verneednum = value; break;
        default: break;
        }
    }
    if (!strtab) {
        return abi_error("DT_STRTAB is absent");
    }
    if (!strsz) {
        return abi_error("DT_STRSZ is absent");
    }
    if (*strsz == 0 || *strsz > 1024 * 1024) {
        return abi_error("dynamic string table is invalid");
    }
    result.string_offset = *strtab;
    result.string_size = *strsz;
    return result;
}

Result<std::size_t> file_offset(const std::vector<Load>& loads, std::uint64_t address,
                                std::uint64_t size) {
    for (const auto& load : loads) {
        if (overflows(address, size)) {
            return abi_error("virtual address overflows");
        }
        if (overflows(load.address, load.file_size)) {
            return abi_error("load segment overflows");
        }
        if (address >= load.address && address + size <= load.address + load.file_size) {
            // The segment's full file range was checked in read_program_headers.
            return static_cast<std::size_t>(load.offset + (address - load.address));
        }
    }
    return abi_error("virtual address is not backed by a PT_LOAD segment");
}

Result<std::string> dynamic_string(Bytes strings, std::uint64_t offset) {
    if (offset >= strings.size()) {
        return abi_error("dynamic string offset escapes the table");
    }
    const auto tail = strings.subspan(static_cast<std::size_t>(offset));
    const auto end = std::ranges::find(tail, std::uint8_t{0});
    if (end == tail.end()) {
        return abi_error("dynamic string is unterminated");
    }
    const auto length = static_cast<std::size_t>(end - tail.begin());
    if (length > MAX_STRING) {
        return abi_error("dynamic string exceeds the bound");
    }
    const auto text = byte_text(tail.first(length));
    if (!core::valid_utf8(text)) {
        return abi_error("dynamic string is not UTF-8");
    }
    return std::string(text);
}

Result<void> read_strings(Bytes strings, const std::vector<std::uint64_t>& offsets,
                          std::vector<std::string>& output) {
    for (const auto offset : offsets) {
        auto text = dynamic_string(strings, offset);
        if (!text) {
            return text.error();
        }
        output.push_back(std::move(*text));
    }
    return {};
}

struct Versions {
    std::vector<std::string> glibc;
    std::vector<std::string> other;
    std::map<std::string, std::vector<std::string>> libraries;
};

Result<void> read_version_aux(Bytes bytes, Bytes strings, std::size_t aux, std::uint16_t count,
                              const std::string& library, Versions& versions) {
    for (std::uint16_t index = 0; index < count; ++index) {
        const auto end = checked_end(aux, 16, bytes.size(), "version aux entry");
        if (!end) {
            return end.error();
        }
        auto name = dynamic_string(strings, little<std::uint32_t>(bytes, aux + 8));
        if (!name) {
            return name.error();
        }
        if (*name == "GLIBC_PRIVATE") {
            return abi_error("GLIBC_PRIVATE is forbidden");
        }
        if (name->starts_with("GLIBC_")) {
            auto version = name->substr(6);
            if (!parse_dotted(version)) {
                return abi_error("GLIBC version token is malformed");
            }
            versions.glibc.push_back(std::move(version));
        } else {
            versions.other.push_back(*name);
        }
        versions.libraries[library].push_back(std::move(*name));
        if (index + 1 < count) {
            const auto next = little<std::uint32_t>(bytes, aux + 12);
            if (next == 0) {
                return abi_error("version aux chain ended early");
            }
            const auto next_aux = checked_end(aux, next, bytes.size(), "version aux chain");
            if (!next_aux) {
                return next_aux.error();
            }
            aux = *next_aux;
        }
    }
    return {};
}

Result<Versions> read_versions(Bytes bytes, Bytes strings, const std::vector<Load>& loads,
                               const DynamicTable& table) {
    Versions versions;
    if (!table.verneed) {
        return versions;
    }
    if (!table.verneednum) {
        return abi_error("DT_VERNEEDNUM is absent");
    }
    const auto count = *table.verneednum;
    if (count == 0 || count > MAX_VERSION_NEEDS) {
        return abi_error("version-need count is invalid");
    }
    const auto start = file_offset(loads, *table.verneed, 16);
    if (!start) {
        return start.error();
    }
    auto offset = *start;
    for (std::uint64_t index = 0; index < count; ++index) {
        const auto end = checked_end(offset, 16, bytes.size(), "version need");
        if (!end) {
            return end.error();
        }
        const auto version = little<std::uint16_t>(bytes, offset);
        const auto aux_count = little<std::uint16_t>(bytes, offset + 2);
        if (version != 1 || aux_count > MAX_VERSION_AUX) {
            return abi_error("version need header is invalid");
        }
        const auto library = dynamic_string(strings, little<std::uint32_t>(bytes, offset + 4));
        if (!library) {
            return library.error();
        }
        const auto aux = checked_end(offset, little<std::uint32_t>(bytes, offset + 8),
                                     bytes.size(), "version aux");
        if (!aux) {
            return aux.error();
        }
        const auto result = read_version_aux(bytes, strings, *aux, aux_count, *library, versions);
        if (!result) {
            return result.error();
        }
        if (index + 1 < count) {
            const auto next = little<std::uint32_t>(bytes, offset + 12);
            if (next == 0) {
                return abi_error("version need chain ended early");
            }
            const auto next_need = checked_end(offset, next, bytes.size(), "version need chain");
            if (!next_need) {
                return next_need.error();
            }
            offset = *next_need;
        }
    }
    return versions;
}

}  // namespace

Result<AbiEvidence> parse_elf(Bytes bytes) {
    if (bytes.size() < ELF_HEADER || !has_magic(bytes, ELF_MAGIC)) {
        return abi_error("header is absent or truncated");
    }
    if (bytes[4] != 2 || bytes[5] != 1) {
        return abi_error("class/data must be ELF64 little-endian");
    }
    if (little<std::uint32_t>(bytes, 20) != 1 || little<std::uint16_t>(bytes, 18) != 183) {
        return abi_error("ELF version or AArch64 machine is wrong");
    }
    if (little<std::uint16_t>(bytes, 16) != 3) {
        return abi_error("only ET_DYN PIE executables are accepted");
    }
    auto headers = read_program_headers(bytes);
    if (!headers) {
        return headers.error();
    }
    const auto dynamic = read_dynamic(headers->dynamic);
    if (!dynamic) {
        return dynamic.error();
    }
    const auto start = file_offset(headers->loads, dynamic->string_offset, dynamic->string_size);
    if (!start) {
        return start.error();
    }
    const auto strings = bytes.subspan(*start, static_cast<std::size_t>(dynamic->string_size));
    AbiEvidence evidence;
    evidence.format = "elf";
    evidence.architecture = "aarch64";
    evidence.file_type = "pie-executable";
    evidence.dynamic = true;
    evidence.interpreter = std::move(headers->interpreter);
    for (const auto& [offsets, output] : {
             std::pair{&dynamic->needed, &evidence.needed},
             std::pair{&dynamic->rpath, &evidence.rpath},
             std::pair{&dynamic->runpath, &evidence.runpath},
         }) {
        const auto result = read_strings(strings, *offsets, *output);
        if (!result) {
            return result.error();
        }
    }
    sort_unique(evidence.needed);
    auto versions = read_versions(bytes, strings, headers->loads, *dynamic);
    if (!versions) {
        return versions.error();
    }
    sort_versions(versions->glibc);
    sort_unique(versions->other);
    evidence.glibc_versions = std::move(versions->glibc);
    evidence.max_glibc = max_glibc(evidence.glibc_versions);
    evidence.other_version_needs = std::move(versions->other);
    if (evidence.max_glibc) {
        const auto [major, minor, patch] = *parse_dotted(*evidence.max_glibc);
        if (std::pair{major, minor} > LINUX_MAX_GLIBC) {
            return abi_error("required GLIBC exceeds the policy ceiling");
        }
    }
    for (auto& [library, version_list] : versions->libraries) {
        sort_versions(version_list);
        evidence.version_libraries.push_back({library, std::move(version_list)});
    }
    return evidence;
}

}  // namespace watchdog::platform::release_detail
