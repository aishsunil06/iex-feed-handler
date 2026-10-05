// Core value types shared by the decoders, the book, and the stats layer.
#ifndef IEXFH_TYPES_HPP
#define IEXFH_TYPES_HPP

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>

namespace iexfh {

// A borrowed, non-owning window into a buffer somebody else owns. The whole
// decode path works on these so a packet is never copied on its way to the book.
struct ByteView {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;

    bool empty() const { return size == 0; }
    ByteView subview(std::size_t offset, std::size_t len) const {
        return ByteView{data + offset, len};
    }
};

// IEX quotes prices as a signed integer of 1/10000ths of a dollar.
using Price = std::int64_t;
constexpr Price kPriceScale = 10000;

// Nanoseconds since the UNIX epoch, which is how every IEX timestamp arrives.
using Timestamp = std::int64_t;

enum class Side : std::uint8_t { Buy, Sell };

// Symbols are exactly 8 bytes on the wire, space padded. Keeping them as a
// fixed array means a symbol can key a hash map without allocating.
struct Symbol {
    char bytes[8] = {' ', ' ', ' ', ' ', ' ', ' ', ' ', ' '};

    static Symbol from_wire(const std::uint8_t* src) {
        Symbol s;
        std::memcpy(s.bytes, src, 8);
        return s;
    }
    static Symbol from_text(const char* text);

    // Trailing spaces stripped, for printing only.
    std::string str() const;

    bool operator==(const Symbol& other) const {
        return std::memcmp(bytes, other.bytes, 8) == 0;
    }
    bool operator!=(const Symbol& other) const { return !(*this == other); }
};

struct SymbolHash {
    std::size_t operator()(const Symbol& s) const {
        // FNV-1a over the 8 bytes.
        std::uint64_t h = 1469598103934665603ull;
        for (int i = 0; i < 8; ++i) {
            h ^= static_cast<std::uint8_t>(s.bytes[i]);
            h *= 1099511628211ull;
        }
        return static_cast<std::size_t>(h);
    }
};

} // namespace iexfh

#endif
