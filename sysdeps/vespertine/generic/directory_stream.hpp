#pragma once

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace mlibc::directory_stream {

// Directory streams use the framed packet ABI and carry no display.
constexpr uint32_t packet_magic = 0xc001ca75;
constexpr uint16_t packet_version = 2;
constexpr uint32_t start = 1, end = 2;
constexpr size_t header_size = 16, start_prefix_size = 16;
constexpr uint32_t max_frame_body = 64 * 1024;
constexpr uint64_t max_payload = 64 * 1024;
constexpr uint64_t no_display = UINT64_MAX;

constexpr uint16_t reply = 3, item = 4, description = 5;
constexpr uint32_t number = 1, text = 2;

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

// Read one logical packet. The callback must fill the buffer or return an errno.
template<typename Buffer, typename ReadExact>
int read_packet(Buffer &payload, uint16_t &kind, ReadExact read_exact) {
    size_t received = 0;
    bool first = true;

    for (;;) {
        uint8_t raw_header[header_size];
        int error = read_exact(raw_header, sizeof(raw_header));
        if (error)
            return error;

        Cursor header{raw_header, sizeof(raw_header)};
        uint32_t magic, flags, size;
        uint16_t version, frame_kind;
        if (!header.integer(magic) || !header.integer(version) || !header.integer(frame_kind)
                || !header.integer(flags) || !header.integer(size)
                || magic != packet_magic || version != packet_version
                || (flags & ~(start | end)) || size > max_frame_body
                || ((flags & start) != 0) != first)
            return EIO;

        if (first) {
            if (size < start_prefix_size)
                return EIO;

            uint8_t raw_prefix[start_prefix_size];
            error = read_exact(raw_prefix, sizeof(raw_prefix));
            if (error)
                return error;

            Cursor prefix{raw_prefix, sizeof(raw_prefix)};
            uint64_t length, display_length;
            if (!prefix.integer(length) || !prefix.integer(display_length)
                    || length > max_payload || display_length != no_display)
                return EIO;

            kind = frame_kind;
            payload.resize(static_cast<size_t>(length));
            size -= start_prefix_size;
            first = false;
        } else if (size == 0 || frame_kind != kind) {
            return EIO;
        }

        size_t remaining = payload.size() - received;
        if (size > remaining || ((flags & end) != 0) != (size == remaining))
            return EIO;

        if (size) {
            error = read_exact(payload.data() + received, size);
            if (error)
                return error;
            received += size;
        }

        if (flags & end)
            return 0;
    }
}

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
            } else if (tags[i] != number && tags[i] != text) {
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
                return false;
            }
        }
        return c.remaining == 0;
    }
};

} // namespace mlibc::directory_stream
