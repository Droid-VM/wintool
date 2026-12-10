#pragma once
// Native MOF/MFL class compilation into an offline WMI repository: the class
// subset of mofcomp, with the record layout rules learnt from Microsoft-compiled
// repositories. Instances are never written; a source whose instances differ
// from its registered predecessor is refused by the caller.
#include "wmi_store.hpp"
#include <functional>

namespace wmi {
struct MofQualifier {
    U16 name;
    Value value;
    std::vector<std::string> flavors; // lower case
    bool operator==(const MofQualifier &) const = default;
};
struct MofFeature {
    bool method = false;
    U16 name, type; // a method's type is its return type
    bool ref = false, array = false;
    std::vector<MofQualifier> qualifiers;
    std::optional<Value> initial; // property default (nullopt: none or NULL)
    std::vector<MofFeature> params;
    bool operator==(const MofFeature &) const = default;
};
struct MofClass {
    U16 name, superclass, name_space;
    // The classflags pragma in force at its declaration: 0x40 (force mode)
    // replaces a stored class instead of merging into it (storagewmi.mfl).
    uint32_t flags = 0;
    std::vector<MofQualifier> qualifiers;
    std::vector<MofFeature> features;
    bool operator==(const MofClass &) const = default;
};
struct MofInstance {
    U16 class_name, alias, name_space;
    std::vector<MofQualifier> qualifiers;
    std::vector<std::pair<U16, Value>> properties;
    bool operator==(const MofInstance &) const = default;
};
struct MofSource {
    std::vector<MofClass> classes;
    std::vector<MofInstance> instances;
    // DeleteClass(name, NOFAIL) pragmas: (namespace, class).
    std::vector<std::pair<U16, U16>> deleted_classes;
    // DeleteInstance(path, NOFAIL) pragmas: (namespace, object path). Instances are
    // not compiled; like the instances, they must equal the predecessor's.
    std::vector<std::pair<U16, U16>> deleted_instances;
};

// The text of a file a source #includes, by the name it gives.
using MofIncluder = std::function<Bytes(const U16 &name)>;
// UTF-16LE (with BOM) or UTF-8 text.
MofSource parse_mof(View bytes, MofIncluder include = {});

struct MofCompileReport {
    size_t added = 0, changed = 0, unchanged = 0, deleted = 0;
    std::vector<std::string> lines; // "new|changed|deleted <namespace> <class>"
};
// Compile the classes of every source, in order, into one repository
// transaction. `timestamp` is the FILETIME recorded in new class records.
MofCompileReport compile_mof_classes(Repository &repo, const std::vector<const MofSource *> &sources,
                                     uint64_t timestamp);

struct MofNamespaceReport {
    size_t created = 0, renewed = 0;
    std::vector<std::string> lines; // "created|renewed <namespace>"
};
// Put the sources' __namespace instances (the only instances this supports),
// in order, as mofcomp does: a new namespace gets its __namespace instance in
// the parent, its __thisNAMESPACE (the parent's security descriptor with every
// ACE inherited) and its __SystemSecurity; an existing one has its instance
// rewritten with the new timestamp. Run before compile_mof_classes.
MofNamespaceReport put_mof_namespaces(Repository &repo, const std::vector<const MofSource *> &sources,
                                      uint64_t timestamp);

// Developer commands on a repository directory: keys, record, roundtrip, compile.
int wmi_command(int argc, char **argv);
} // namespace wmi
