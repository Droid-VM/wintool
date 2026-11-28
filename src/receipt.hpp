#pragma once
#include <json/json.h>
#include <cstdint>
#include <string>
// Token binds a rename/publication receipt to a particular journaled file.
inline std::string file_identity(uint64_t dev, uint64_t ino, uint64_t size) {
    return std::to_string(dev) + ":" + std::to_string(ino) + ":" + std::to_string(size);
}
