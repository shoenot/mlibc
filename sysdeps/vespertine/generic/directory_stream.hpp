#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mlibc::directory_stream {

// V2 packet and record tags from vespertine-abi.
constexpr uint16_t reply = 3, item = 4, description = 5;
constexpr uint32_t number = 1, text = 2, text_list = 3;
constexpr uint32_t max_payload = 64 * 1024;

struct Text {
    const uint8_t *data;
    size_t size;

    bool equals(const char *s) const {
        for (size_t i = 0; i < size; ++i) {
            if (!s[i] || data[i] != static_cast<uint8_t>(s[i]))
                return false;
        }
        return s[size] == '\0';
    }
};

// Vespertine x86-64 uses little endian. memcpy also handles unaligned fields.
struct Cursor {
    const uint8_t *data;
    size_t remaining;

    template<typename T>
    bool integer(T &value) {
        if (remaining < sizeof(T))
            return false;
        memcpy(&value, data, sizeof(T));
        data += sizeof(T);
        remaining -= sizeof(T);
        return true;
    }

    bool string(Text &value) {
        uint32_t n;
        if (!integer(n) || n > remaining)
            return false;
        value = {data, n};
        data += n;
        remaining -= n;
        return true;
    }
};

struct Entry {
    Text name;
    uint64_t kind;
};

struct Schema {
    uint32_t id = 0;
    uint32_t count = 0;
    uint32_t tags[64]{};
    int name_index = -1;
    int kind_index = -1;

    bool declare(Cursor &c) {
        uint32_t version;
        Text name;
        if (id || !c.integer(id) || id < 256 || !c.integer(version) || version != 1
                || !c.string(name) || !name.equals("vespertine.os.DirEntry")
                || !c.integer(count) || count > 64)
            return false;

        for (uint32_t i = 0; i < count; ++i) {
            Text key;
            if (!c.string(key) || !c.integer(tags[i]))
                return false;
            if (key.equals("name")) {
                if (name_index >= 0 || tags[i] != text)
                    return false;
                name_index = i;
            } else if (key.equals("kind")) {
                if (kind_index >= 0 || tags[i] != number)
                    return false;
                kind_index = i;
            } else if (tags[i] != number && tags[i] != text && tags[i] != text_list) {
                return false;
            }
        }
        return name_index >= 0 && kind_index >= 0 && c.remaining == 0;
    }

    bool decode(Cursor &c, Entry &entry) const {
        uint32_t type;
        if (!id || !c.integer(type) || type != id)
            return false;
        for (uint32_t i = 0; i < count; ++i) {
            if (tags[i] == number) {
                uint64_t value;
                if (!c.integer(value))
                    return false;
                if (static_cast<int>(i) == kind_index)
                    entry.kind = value;
            } else if (tags[i] == text) {
                Text value;
                if (!c.string(value))
                    return false;
                if (static_cast<int>(i) == name_index)
                    entry.name = value;
            } else {
                uint32_t n;
                Text ignored;
                if (!c.integer(n) || n > 4096)
                    return false;
                for (uint32_t j = 0; j < n; ++j)
                    if (!c.string(ignored))
                        return false;
            }
        }
        return c.remaining == 0;
    }
};

} // namespace mlibc::directory_stream
