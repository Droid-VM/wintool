// SPDX-License-Identifier: GPL-3.0-or-later
#include "driver_sig.hpp"
#include "catalog.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <json/json.h>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace wt_driver_sig {
namespace {

std::string lower_str(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<uint8_t> read_file_bytes(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open file: " + p.string());
    in.seekg(0, std::ios::end);
    const auto sz = in.tellg();
    if (sz < 0 || sz > (64LL << 20)) throw std::runtime_error("invalid file size: " + p.string());
    std::vector<uint8_t> out(static_cast<size_t>(sz));
    in.seekg(0, std::ios::beg);
    if (sz > 0) in.read(reinterpret_cast<char *>(out.data()), sz);
    return out;
}

std::string find_catalog_for_inf(const fs::path &inf_path) {
    // Look for a sibling .cat file matching the INF stem first, then any .cat in the same dir.
    const auto dir = inf_path.parent_path();
    const auto stem_lower = lower_str(inf_path.stem().string());
    std::string fallback;
    std::error_code ec;
    for (const auto &entry : fs::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        if (lower_str(entry.path().extension().string()) != ".cat") continue;
        if (lower_str(entry.path().stem().string()) == stem_lower) {
            return entry.path().string();
        }
        if (fallback.empty()) fallback = entry.path().string();
    }
    return fallback;
}

Json::Value inspect_one_inf(const fs::path &inf_path) {
    Json::Value item(Json::objectValue);
    item["path"] = inf_path.string();
    item["name"] = inf_path.filename().string();

    const std::string cat_path = find_catalog_for_inf(inf_path);
    if (cat_path.empty()) {
        item["status"] = "unsigned";
        item["microsoftRoot"] = false;
        item["signer"] = "";
        item["failure"] = "No catalog (.cat) file found alongside INF";
        return item;
    }

    item["catalogPath"] = cat_path;
    try {
        const auto cat_bytes = read_file_bytes(cat_path);
        const auto cat = read_driver_catalog(cat_bytes, {});
        item["microsoftRoot"] = cat.microsoft_root;
        item["signer"] = cat.signer;
        item["failure"] = cat.failure;

        // Also check whether the INF itself is hashed inside the catalog.
        const auto inf_bytes = read_file_bytes(inf_path);
        const bool covers_inf = driver_catalog_lists(cat, inf_bytes);
        item["coversInf"] = covers_inf;

        if (!covers_inf) {
            item["status"] = "unsigned";
            if (item["failure"].asString().empty()) {
                item["failure"] = "Catalog does not cover INF digest";
            }
        } else if (cat.microsoft_root) {
            item["status"] = "microsoft_trusted";
        } else if (!cat.signer.empty()) {
            item["status"] = "custom_signed";
        } else {
            // Catalog parses and covers INF, signer chain not anchored to built-in MS root.
            item["status"] = "custom_signed";
        }
    } catch (const std::exception &e) {
        item["status"] = "unsigned";
        item["microsoftRoot"] = false;
        item["signer"] = "";
        item["failure"] = e.what();
    }
    return item;
}

void collect_infs(const fs::path &p, std::vector<fs::path> &out) {
    std::error_code ec;
    if (fs::is_regular_file(p, ec)) {
        if (lower_str(p.extension().string()) == ".inf") {
            out.push_back(p);
        }
        return;
    }
    if (fs::is_directory(p, ec)) {
        fs::recursive_directory_iterator it(p, fs::directory_options::skip_permission_denied, ec);
        fs::recursive_directory_iterator end;
        while (!ec && it != end) {
            std::error_code entry_ec;
            if (it->is_regular_file(entry_ec) && lower_str(it->path().extension().string()) == ".inf") {
                out.push_back(it->path());
            }
            it.increment(ec);
        }
    }
}

} // namespace

int driver_command(int argc, char **argv) {
    if (argc < 2 || std::string_view(argv[1]) != "inspect-signatures") {
        std::cerr << "usage: wintool driver inspect-signatures [--json] PATH...\n";
        return 2;
    }
    std::vector<fs::path> inputs;
    for (int i = 2; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--json") continue;
        inputs.emplace_back(arg);
    }

    std::vector<fs::path> infs;
    for (const auto &p : inputs) collect_infs(p, infs);
    std::sort(infs.begin(), infs.end());

    Json::Value root(Json::objectValue);
    Json::Value drivers(Json::arrayValue);
    int trusted = 0, custom = 0, unsigned_cnt = 0;
    for (const auto &inf : infs) {
        auto item = inspect_one_inf(inf);
        const auto st = item["status"].asString();
        if (st == "microsoft_trusted") ++trusted;
        else if (st == "custom_signed") ++custom;
        else ++unsigned_cnt;
        drivers.append(std::move(item));
    }
    root["drivers"] = std::move(drivers);
    root["summary"]["total"] = static_cast<int>(infs.size());
    root["summary"]["microsoftTrusted"] = trusted;
    root["summary"]["customSigned"] = custom;
    root["summary"]["unsigned"] = unsigned_cnt;
    root["requiresTestSigning"] = (custom > 0 || unsigned_cnt > 0);
    root["requiresNoIntegrityChecks"] = (unsigned_cnt > 0);

    Json::StreamWriterBuilder writer;
    writer["indentation"] = "";
    std::cout << Json::writeString(writer, root) << '\n';
    return 0;
}

} // namespace wt_driver_sig
