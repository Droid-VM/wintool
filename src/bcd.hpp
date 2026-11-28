#pragma once
#include "disk.hpp"
#include <json/json.h>
#include <vector>
using Bytes = std::vector<uint8_t>;
Json::Value list_bcd(const std::string &path);
void edit_bcd(const std::string &input, const std::string &output, const std::string &object,
              const std::string &key, const std::string &value);
Bytes make_bcd(const Bytes &source, const Layout &layout, const std::string &description);
Json::Value verify_bcd(const Bytes &, const Layout &);
