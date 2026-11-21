#include <qmem/qmem.hpp>
#include <iostream>
#include <fstream>
#include <string>
#include <thread>
#include <vector>
#include <cstdio>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::cerr << "[-] FAIL: " << (msg) << std::endl; \
        ++g_failures; \
    } else { \
        std::cout << "[+] " << (msg) << std::endl; \
    } \
} while (0)

static std::string ReadAll(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

static void TestLevelFilterAndFile() {
    auto& log = qmem::Logger::Instance();

    const std::string path = "qmem_test_logger.log";
    std::remove(path.c_str());

    log.setConsoleEnabled(false);
    log.setLevel(qmem::LogLevel::Info);

    auto opened = log.setFile(path);
    CHECK(opened.ok(), "setFile opens log path");
    CHECK(log.fileEnabled(), "fileEnabled after setFile");

    log.debug("should-not-appear");
    log.info("hello-info");
    log.warn("hello-warn");
    log.error("hello-error");
    log.error(qmem::MakeError(static_cast<NTSTATUS>(0xC0000001L), "nt-fail", "LoggerTest"));

    log.closeFile();
    CHECK(!log.fileEnabled(), "fileEnabled false after closeFile");

    const std::string body = ReadAll(path);
    CHECK(body.find("should-not-appear") == std::string::npos, "DEBUG filtered at Info level");
    CHECK(body.find("[INFO ] hello-info") != std::string::npos, "INFO written to file");
    CHECK(body.find("[WARN ] hello-warn") != std::string::npos, "WARN written to file");
    CHECK(body.find("[ERROR] hello-error") != std::string::npos, "ERROR written to file");
    CHECK(body.find("LoggerTest") != std::string::npos, "Error::toString logged");
    CHECK(body.find("0xC0000001") != std::string::npos, "NTSTATUS in logged Error");

    log.setLevel(qmem::LogLevel::Debug);
    opened = log.setFile(path);
    CHECK(opened.ok(), "setFile reopen append");
    log.debug("now-debug");
    log.closeFile();

    const std::string body2 = ReadAll(path);
    CHECK(body2.find("[DEBUG] now-debug") != std::string::npos, "DEBUG emitted after level drop");

    auto bad = log.setFile("");
    CHECK(bad.isError(), "setFile(\"\") returns Error");
    CHECK(bad.error().context == "Logger::setFile", "setFile error context");

    std::remove(path.c_str());
    log.setConsoleEnabled(true);
    log.setLevel(qmem::LogLevel::Info);
}

static void TestThreadSafety() {
    auto& log = qmem::Logger::Instance();
    const std::string path = "qmem_test_logger_mt.log";
    std::remove(path.c_str());

    log.setConsoleEnabled(false);
    log.setLevel(qmem::LogLevel::Debug);
    CHECK(log.setFile(path).ok(), "setFile for MT test");

    const int kThreads = 4;
    const int kPerThread = 50;
    std::vector<std::thread> threads;
    threads.reserve(static_cast<size_t>(kThreads));
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&log, t, kPerThread]() {
            for (int i = 0; i < kPerThread; ++i)
                log.info("mt-" + std::to_string(t) + "-" + std::to_string(i));
        });
    }
    for (auto& th : threads) th.join();
    log.closeFile();

    const std::string body = ReadAll(path);
    int lines = 0;
    for (char c : body) if (c == '\n') ++lines;
    CHECK(lines == kThreads * kPerThread, "MT log line count matches");

    std::remove(path.c_str());
    log.setConsoleEnabled(true);
    log.setLevel(qmem::LogLevel::Info);
}

int main() {
    try {
        std::cout << "[*] Logger unit tests" << std::endl;
        TestLevelFilterAndFile();
        TestThreadSafety();

        if (g_failures != 0) {
            std::cerr << "[-] " << g_failures << " check(s) failed" << std::endl;
            return 1;
        }
        std::cout << "[***] LOGGER TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
