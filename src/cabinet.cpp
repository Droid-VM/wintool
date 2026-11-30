#include "cabinet.hpp"
#include <mspack.h>
#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <map>
#include <new>
#include <stdexcept>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

struct Cabinet::Impl : mspack_system {
    struct File : mspack_file {
        Impl *owner;
        off_t pos;
        bool output;
    };
    int fd = -1;
    const uint8_t *bytes = nullptr;
    off_t size = 0, start = 0;
    const Sink *sink = nullptr;
    size_t written = 0, expected = 0;
    std::exception_ptr error;
    mscab_decompressor *decoder = nullptr;
    mscabd_cabinet *cab = nullptr;
    std::vector<mscabd_file *> members;
    Impl() : mspack_system{} {
        open = [](mspack_system *s, const char *n, int mode) -> mspack_file * {
            bool output = mode == MSPACK_SYS_OPEN_WRITE;
            if (!n || (output ? strcmp(n, "sink") : mode != MSPACK_SYS_OPEN_READ || strcmp(n, "cab")))
                return nullptr;
            return new (std::nothrow) File{{}, static_cast<Impl *>(s), 0, output};
        };
        close = [](mspack_file *f) { delete static_cast<File *>(f); };
        read = [](mspack_file *f, void *b, int n) -> int {
            auto &v = *static_cast<File *>(f);
            auto &s = *v.owner;
            if (n < 0 || v.output)
                return -1;
            n = int(std::min<off_t>(n, s.size - v.pos));
            if (s.fd >= 0) {
                ssize_t k;
                do {
                    k = pread(s.fd, b, n, s.start + v.pos);
                } while (k < 0 && errno == EINTR);
                if (k < 0)
                    return -1;
                n = k;
            } else if (n)
                memcpy(b, s.bytes + v.pos, n);
            v.pos += n;
            return n;
        };
        write = [](mspack_file *f, void *b, int n) -> int {
            auto &v = *static_cast<File *>(f);
            auto &s = *v.owner;
            if (!v.output || n < 0 || !s.sink || size_t(n) > s.expected - s.written)
                return -1;
            try {
                (*s.sink)({static_cast<const uint8_t *>(b), size_t(n)});
                s.written += n;
                return n;
            } catch (...) {
                s.error = std::current_exception();
                return -1;
            }
        };
        seek = [](mspack_file *f, off_t off, int mode) -> int {
            auto &v = *static_cast<File *>(f);
            off_t base = 0, end;
            if (v.output)
                return -1;
            if (mode == MSPACK_SYS_SEEK_CUR)
                base = v.pos;
            else if (mode == MSPACK_SYS_SEEK_END)
                base = v.owner->size;
            else if (mode != MSPACK_SYS_SEEK_START)
                return -1;
            if (__builtin_add_overflow(base, off, &end) || end < 0 || end > v.owner->size)
                return -1;
            v.pos = end;
            return 0;
        };
        tell = [](mspack_file *f) { return static_cast<File *>(f)->pos; };
        message = quiet;
        alloc = [](mspack_system *, size_t n) { return std::malloc(n); };
        free = std::free;
        copy = [](void *src, void *dest, size_t n) { memcpy(dest, src, n); };
    }
    static void quiet(mspack_file *, const char *, ...) {}
    void load() {
        decoder = mspack_create_cab_decompressor(this);
        if (!decoder)
            throw std::runtime_error("cannot create CAB decoder");
        cab = decoder->open(decoder, "cab");
        if (!cab || (cab->flags & (MSCAB_HDR_PREVCAB | MSCAB_HDR_NEXTCAB)))
            throw std::runtime_error("invalid or multipart UUP CAB");
        std::map<mscabd_folder *, size_t> folders;
        for (auto *f = cab->folders; f; f = f->next)
            folders.emplace(f, folders.size());
        uint64_t expanded = 0;
        for (auto *f = cab->files; f; f = f->next) {
            expanded += f->length;
            if (members.size() >= 65536 || expanded > (8ULL << 30) || !folders.count(f->folder))
                throw std::runtime_error("CAB exceeds resource limits");
            members.push_back(f);
        }
        std::stable_sort(members.begin(), members.end(), [&](auto *a, auto *b) {
            if (a->folder != b->folder)
                return folders.at(a->folder) < folders.at(b->folder);
            return a->offset < b->offset;
        });
    }
    ~Impl() {
        if (cab)
            decoder->close(decoder, cab);
        if (decoder)
            mspack_destroy_cab_decompressor(decoder);
    }
};
Cabinet::Cabinet(int fd) : impl(std::make_unique<Impl>()) {
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0)
        throw std::runtime_error("invalid cached cabinet");
    impl->fd = fd;
    impl->size = st.st_size;
    impl->load();
}
Cabinet::Cabinet(int fd, uint64_t start, uint64_t length) : impl(std::make_unique<Impl>()) {
    struct stat st{};
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 || !length ||
        start > uint64_t(st.st_size) || length > uint64_t(st.st_size) - start)
        throw std::runtime_error("invalid embedded cabinet range");
    impl->fd = fd;
    impl->start = start;
    impl->size = length;
    impl->load();
}
Cabinet::Cabinet(std::span<const uint8_t> b) : impl(std::make_unique<Impl>()) {
    impl->bytes = b.data();
    impl->size = b.size();
    impl->load();
}
Cabinet::~Cabinet() = default;
size_t Cabinet::count() const {
    return impl->members.size();
}
const char *Cabinet::name(size_t i) const {
    return impl->members.at(i)->filename;
}
uint32_t Cabinet::length(size_t i) const {
    return impl->members.at(i)->length;
}
void Cabinet::stream(size_t i, const Sink &cb) {
    auto &s = *impl;
    auto f = s.members.at(i);
    s.sink = &cb;
    s.expected = f->length;
    s.written = 0;
    s.error = nullptr;
    auto err = s.decoder->extract(s.decoder, f, "sink");
    s.sink = nullptr;
    if (s.error)
        std::rethrow_exception(s.error);
    if (err || s.written != s.expected)
        throw std::runtime_error("CAB decompression failed (code " + std::to_string(err) + ")");
}
std::vector<uint8_t> Cabinet::member(const std::string &wanted, size_t limit) {
    size_t match = count();
    for (size_t i = 0; i < count(); i++)
        if (!strcasecmp(name(i), wanted.c_str())) {
            if (match != count())
                throw std::runtime_error("ambiguous CAB member: " + wanted);
            match = i;
        }
    if (match == count() || length(match) > limit)
        throw std::runtime_error("missing or oversized CAB member: " + wanted);
    std::vector<uint8_t> out;
    out.reserve(length(match));
    stream(match, [&](auto bytes) { out.insert(out.end(), bytes.begin(), bytes.end()); });
    return out;
}
