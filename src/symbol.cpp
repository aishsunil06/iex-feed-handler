#include "iexfh/types.hpp"

namespace iexfh {

Symbol Symbol::from_text(const char* text) {
    Symbol s;
    for (int i = 0; i < 8; ++i) {
        if (text && text[i] != '\0') {
            s.bytes[i] = text[i];
        } else {
            // Leave the rest as the spaces the default member initialiser set,
            // which is how IEX pads a symbol shorter than 8 characters.
            break;
        }
    }
    return s;
}

std::string Symbol::str() const {
    std::size_t end = 8;
    while (end > 0 && bytes[end - 1] == ' ') --end;
    return std::string(bytes, end);
}

} // namespace iexfh
