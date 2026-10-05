// A test framework small enough to read in one sitting, so the project stays
// dependency free. Tests register themselves at static init; main() runs them.
#ifndef IEXFH_TEST_FRAMEWORK_HPP
#define IEXFH_TEST_FRAMEWORK_HPP

#include <cstdio>
#include <string>
#include <vector>

namespace iexfh_test {

struct TestCase {
    const char* name;
    void (*fn)();
};

std::vector<TestCase>& registry();
void report_failure(const char* file, int line, const std::string& what);
int run_all(const char* filter);

struct Registrar {
    Registrar(const char* name, void (*fn)()) { registry().push_back({name, fn}); }
};

} // namespace iexfh_test

#define TEST(name)                                                            \
    static void name();                                                       \
    static ::iexfh_test::Registrar registrar_##name(#name, name);             \
    static void name()

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            ::iexfh_test::report_failure(__FILE__, __LINE__,                  \
                                         "CHECK failed: " #cond);             \
            return;                                                           \
        }                                                                     \
    } while (0)

#define CHECK_EQ(a, b)                                                        \
    do {                                                                      \
        auto va_ = (a);                                                       \
        auto vb_ = (b);                                                       \
        if (!(va_ == vb_)) {                                                   \
            ::iexfh_test::report_failure(                                     \
                __FILE__, __LINE__,                                           \
                std::string("CHECK_EQ failed: " #a " == " #b " (")            \
                    + ::iexfh_test::show(va_) + " vs "                        \
                    + ::iexfh_test::show(vb_) + ")");                         \
            return;                                                           \
        }                                                                     \
    } while (0)

namespace iexfh_test {
template <typename T>
std::string show(const T& v) {
    return std::to_string(v);
}
inline std::string show(const std::string& v) { return v; }
inline std::string show(bool v) { return v ? "true" : "false"; }
inline std::string show(char v) { return std::string(1, v); }
} // namespace iexfh_test

#endif
