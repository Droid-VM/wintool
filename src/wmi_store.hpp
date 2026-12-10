#pragma once
// Offline WMI CIM repository (Win8+ SHA-256 keyed): a copy-on-write writer and
// a codec for class definition records. Nothing here runs a WMI service.
//
// Repository facts this relies on (all verified against repdrvfs and
// Microsoft-serviced repositories):
// - OBJECTS.DATA and INDEX.BTR are arrays of 8 KiB pages. Three MAPPING files
//   hold successive generations; each maps logical to physical pages for the
//   data and the index section. The current one carries a trailing u32 of 1.
// - A mapping entry is six u32: physical|flags, page checksum, free bytes,
//   (index entry 0 only) the B-tree root, generation id, last-written id.
// - The page checksum is CRC-32 over the 16 bytes at offsets 0, 512, ..., 7680.
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace wmi {
using Bytes = std::vector<uint8_t>;
using View = std::span<const uint8_t>;
using U16 = std::u16string;

constexpr uint32_t array_flag = 0x2000;
constexpr uint32_t override_flag = 0x4000; // property inherited and overridden
constexpr uint8_t flavor_to_instance = 0x01, flavor_to_subclass = 0x02, flavor_disable_override = 0x10,
                  flavor_amended = 0x80;

// SHA-256 of the upper-cased UTF-16LE name, as upper-case hex (index keys).
std::string name_hash(const U16 &name);
U16 widen(const std::string &utf8);
std::string narrow(const U16 &text); // UTF-8
U16 folded(U16 s);                   // ASCII and Latin-1 case folding, as used for names
bool same_name(const U16 &a, const U16 &b);

struct Value {
    // alias: a MOF instance reference ($name in s); never stored.
    enum Kind : uint8_t { none, boolean, integer, real, text, list, object, alias } kind = none;
    bool b = false;
    int64_t i = 0;
    double d = 0;
    U16 s;
    std::vector<Value> items;
    uint32_t object_ref = 0; // embedded object values are kept as heap references
    bool operator==(const Value &) const = default;
};
struct Qualifier {
    U16 name;
    uint8_t flavor = 0;
    uint32_t type = 0;
    Value value;
    bool operator==(const Qualifier &) const = default;
};
struct Property {
    U16 name;
    uint32_t type = 0;
    uint16_t index = 0;
    uint32_t offset = 0, level = 0;
    std::vector<Qualifier> qualifiers;
    bool operator==(const Property &) const = default;
};
using DefaultState = std::map<uint16_t, std::pair<uint8_t, Value>>; // bit0 no value, bit1 inherited
using Slots = std::map<uint16_t, std::pair<uint32_t, uint32_t>>;   // index -> (type, offset)

struct Method;
struct ClassPart {
    uint8_t flags = 0;
    std::optional<U16> name; // nullopt: the empty part of a root embedded object
    Bytes derivation;
    std::vector<Qualifier> qualifiers;
    std::vector<Property> properties;
    Bytes defaults, heap; // as stored (decode); encoding uses state and slots
    DefaultState state;
    Slots slots;
};
struct EmbeddedObject {
    uint8_t flags = 0;
    U16 server, name_space;
    std::vector<std::pair<ClassPart, std::vector<Method>>> parts;
    // The object as stored, written back verbatim (with its spare heap space)
    // when a class record is re-encoded around it unchanged.
    Bytes raw;
};
struct Method {
    U16 name;
    uint32_t flags = 0, origin = 0;
    std::vector<Qualifier> qualifiers;
    std::optional<EmbeddedObject> in, out;
};
struct ClassRecord {
    U16 superclass;
    uint64_t timestamp = 0;
    ClassPart part;
    std::vector<Method> methods;
};

ClassRecord decode_class(View record);
DefaultState decode_defaults(const ClassPart &part, const Slots &slots);
Bytes encode_class(const ClassRecord &record);
uint32_t value_size(uint32_t type);

// Copy-on-write transaction over one repository. Changed pages are appended,
// the new generation (id and version = max + 1) replaces the oldest mapping
// file, and older generations stay intact for repdrvfs recovery.
class Repository {
  public:
    Repository(std::vector<std::optional<Bytes>> mappings, Bytes index, Bytes objects);
    std::vector<std::string> keys(const std::string &prefix) const;
    Bytes record(const std::string &address) const; // "logical.id.size"
    // The full index key and record of an active class definition.
    std::optional<std::pair<std::string, Bytes>> class_definition(const U16 &name_space, const U16 &name) const;

    void remove_object(const std::string &address);
    std::string add_object(View blob);
    void replace_key(const std::string &old_key, const std::string &new_key);
    void insert_key(const std::string &key);
    void remove_key(const std::string &key);
    bool changed() const { return dirty; }
    uint32_t generation() const { return new_id; }

    struct Files {
        Bytes index, objects;
        std::vector<std::optional<Bytes>> mappings; // same slots as the input
    };
    Files commit() const;

  private:
    struct Section {
        uint32_t version = 0, id = 0, prev = 0, pages = 0;
        std::vector<std::array<uint32_t, 6>> entries;
        std::vector<uint32_t> free;
    };
    struct Mapping {
        Section data, index;
        std::optional<uint32_t> trailer;
    };
    struct IndexPage {
        std::vector<uint32_t> children;
        std::vector<std::string> keys;
    };
    std::vector<std::optional<Mapping>> maps;
    std::vector<std::optional<Bytes>> raw_maps;
    Section data, index;
    Bytes index_bytes, object_bytes;
    size_t current = 0, target = 0;
    uint32_t new_id = 0;
    std::set<uint32_t> used_ids;
    // Physical pages this generation wrote: no committed mapping refers to them.
    std::set<uint32_t> written_data, written_index;
    // Single-page object pages this generation created, still with room for
    // more records: add_object packs small records into them, as repdrvfs
    // does, instead of giving each record a page of its own.
    std::vector<uint32_t> open_pages;
    bool dirty = false;

    Bytes page(bool is_index, uint32_t logical) const;
    void write_page(bool is_index, uint32_t logical, View page, uint32_t free_bytes);
    IndexPage index_page(uint32_t logical) const;
    void store_index_page(uint32_t logical, IndexPage p);
    uint32_t root() const;
    struct Path {
        std::vector<std::pair<uint32_t, size_t>> nodes; // logical page, key slot
        bool found = false;
    };
    Path locate(const std::string &key) const;
};
} // namespace wmi
