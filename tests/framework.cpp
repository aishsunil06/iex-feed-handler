#include "framework.hpp"

#include <cstring>

namespace iexfh_test {

namespace {
bool g_current_failed = false;
int g_failures = 0;
} // namespace

std::vector<TestCase>& registry() {
    static std::vector<TestCase> cases;
    return cases;
}

void report_failure(const char* file, int line, const std::string& what) {
    g_current_failed = true;
    ++g_failures;
    std::fprintf(stderr, "  %s:%d: %s\n", file, line, what.c_str());
}

int run_all(const char* filter) {
    int passed = 0;
    int failed = 0;
    for (const TestCase& tc : registry()) {
        if (filter && *filter && std::strstr(tc.name, filter) == nullptr) continue;
        g_current_failed = false;
        tc.fn();
        if (g_current_failed) {
            std::fprintf(stderr, "FAIL %s\n", tc.name);
            ++failed;
        } else {
            ++passed;
        }
    }
    std::fprintf(stderr, "\n%d passed, %d failed, %d assertions failed\n",
                 passed, failed, g_failures);
    return failed == 0 ? 0 : 1;
}

} // namespace iexfh_test

int main(int argc, char** argv) {
    return iexfh_test::run_all(argc > 1 ? argv[1] : "");
}
