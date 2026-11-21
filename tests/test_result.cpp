#include <qmem/qmem.hpp>
#include <iostream>
#include <cstring>
#include <string>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::cerr << "[-] FAIL: " << (msg) << std::endl; \
        ++g_failures; \
    } else { \
        std::cout << "[+] " << (msg) << std::endl; \
    } \
} while (0)

static void TestResultBasics() {
    auto ok = qmem::Result<int>::Ok(42);
    CHECK(ok.ok(), "Result<int>::Ok reports ok");
    CHECK(static_cast<bool>(ok), "Result<int>::Ok is truthy");
    CHECK(ok.value() == 42, "Result<int>::value() == 42");
    CHECK(ok.valueOr(0) == 42, "Result<int>::valueOr on Ok");

    auto err = qmem::Result<int>::Err(
        qmem::MakeError(static_cast<NTSTATUS>(0xC0000005L), "access violation", "Test"));
    CHECK(err.isError(), "Result<int>::Err reports isError");
    CHECK(!err, "Result<int>::Err is falsy");
    CHECK(err.valueOr(-1) == -1, "Result<int>::valueOr on Err");
    CHECK(err.error().status == static_cast<NTSTATUS>(0xC0000005L), "Error.status preserved");
    CHECK(err.error().context == "Test", "Error.context preserved");
    CHECK(err.error().toString().find("0xC0000005") != std::string::npos,
          "Error.toString includes NTSTATUS hex");

    bool threw = false;
    try { (void)err.value(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw, "value() throws on Err");

    threw = false;
    try { (void)ok.error(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw, "error() throws on Ok");
}

static void TestResultVoid() {
    auto ok = qmem::Result<void>::Ok();
    CHECK(ok.ok(), "Result<void>::Ok");

    auto err = qmem::Result<void>::Err(qmem::MakeError("nope", "Ctx"));
    CHECK(err.isError(), "Result<void>::Err");
    CHECK(err.error().message == "nope", "Result<void> error message");
    CHECK(err.error().status == 0, "local Error has status 0");
}

static void TestMemoryExRoundTrip() {
    qmem::MemoryManager mm;

    auto alloc = mm.AllocEx(4096, qmem::Protection::ReadWrite);
    CHECK(alloc.ok(), "AllocEx succeeds");
    void* ptr = alloc.value();
    CHECK(ptr != nullptr, "AllocEx returns non-null");

    const char payload[] = "qmem-result-ex";
    auto wr = mm.WriteEx(ptr, payload, sizeof(payload));
    CHECK(wr.ok(), "WriteEx succeeds");

    char buf[sizeof(payload)] = {};
    auto rd = mm.ReadEx(ptr, buf, sizeof(payload));
    CHECK(rd.ok(), "ReadEx succeeds");
    CHECK(std::memcmp(buf, payload, sizeof(payload)) == 0, "ReadEx matches WriteEx");

    uint32_t oldProt = 0;
    auto pr = mm.ProtectEx(ptr, 4096, qmem::Protection::ReadOnly, &oldProt);
    CHECK(pr.ok(), "ProtectEx succeeds");
    CHECK(oldProt != 0, "ProtectEx reports old protection");

    // Restore RW so Dealloc is fine on any platform quirks
    (void)mm.ProtectEx(ptr, 4096, qmem::Protection::ReadWrite, &oldProt);

    auto fr = mm.DeallocEx(ptr);
    CHECK(fr.ok(), "DeallocEx succeeds");
}

static void TestMemoryExFailures() {
    qmem::MemoryManager mm;

    auto badAlloc = mm.AllocEx(0);
    CHECK(badAlloc.isError(), "AllocEx(0) fails");
    CHECK(badAlloc.error().context == "MemoryManager::Alloc", "AllocEx context");

    auto badWrite = mm.WriteEx(nullptr, "x", 1);
    CHECK(badWrite.isError(), "WriteEx(null) fails");
    CHECK(badWrite.error().message.find("invalid") != std::string::npos, "WriteEx invalid args");

    auto badRead = mm.ReadEx(nullptr, nullptr, 0);
    CHECK(badRead.isError(), "ReadEx(null) fails");

    auto badDealloc = mm.DeallocEx(nullptr);
    CHECK(badDealloc.isError(), "DeallocEx(null) fails");

    // Legacy bool APIs remain usable and agree with Ex on failure
    CHECK(!mm.Write(nullptr, "x", 1), "legacy Write fails on null");
    CHECK(mm.Alloc(0) == nullptr, "legacy Alloc(0) returns null");
}

int main() {
    try {
        std::cout << "[*] Result / Error unit tests" << std::endl;
        TestResultBasics();
        TestResultVoid();
        TestMemoryExRoundTrip();
        TestMemoryExFailures();

        if (g_failures != 0) {
            std::cerr << "[-] " << g_failures << " check(s) failed" << std::endl;
            return 1;
        }
        std::cout << "[***] RESULT TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
