#include <qmem/logger.hpp>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace qmem {

Logger& Logger::Instance() {
    static Logger instance;
    return instance;
}

Logger::Logger()
    : m_level(static_cast<int>(LogLevel::Info))
    , m_console(true)
    , m_fileOpen(false) {
}

Logger::~Logger() {
    closeFile();
}

void Logger::setLevel(LogLevel level) {
    m_level.store(static_cast<int>(level), std::memory_order_relaxed);
}

LogLevel Logger::level() const {
    return static_cast<LogLevel>(m_level.load(std::memory_order_relaxed));
}

void Logger::setConsoleEnabled(bool enabled) {
    m_console.store(enabled, std::memory_order_relaxed);
}

bool Logger::consoleEnabled() const {
    return m_console.load(std::memory_order_relaxed);
}

Result<void> Logger::setFile(const std::string& path) {
    constexpr const char* kCtx = "Logger::setFile";
    if (path.empty())
        return Result<void>::Err(MakeError("path is empty", kCtx));

    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_fileOpen) {
        m_file.close();
        m_fileOpen = false;
    }

    m_file.open(path, std::ios::out | std::ios::app);
    if (!m_file.is_open())
        return Result<void>::Err(MakeError("failed to open log file", kCtx));

    m_fileOpen = true;
    return Result<void>::Ok();
}

void Logger::closeFile() {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_fileOpen) {
        m_file.flush();
        m_file.close();
        m_fileOpen = false;
    }
}

bool Logger::fileEnabled() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_fileOpen;
}

void Logger::log(LogLevel level, const std::string& message) {
    if (static_cast<int>(level) < m_level.load(std::memory_order_relaxed))
        return;
    std::lock_guard<std::mutex> lock(m_mutex);
    emitLocked(level, message);
}

void Logger::debug(const std::string& message) { log(LogLevel::Debug, message); }
void Logger::info(const std::string& message)  { log(LogLevel::Info, message); }
void Logger::warn(const std::string& message)  { log(LogLevel::Warn, message); }
void Logger::error(const std::string& message) { log(LogLevel::Error, message); }

void Logger::error(const Error& err) {
    log(LogLevel::Error, err.toString());
}

const char* Logger::levelName(LogLevel level) {
    switch (level) {
    case LogLevel::Debug: return "DEBUG";
    case LogLevel::Info:  return "INFO ";
    case LogLevel::Warn:  return "WARN ";
    case LogLevel::Error: return "ERROR";
    }
    return "?????";
}

std::string Logger::timestamp() {
    using clock = std::chrono::system_clock;
    const auto now = clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        now.time_since_epoch()) % 1000;
    const std::time_t t = clock::to_time_t(now);
    std::tm local{};
#if defined(_WIN32)
    if (localtime_s(&local, &t) != 0) return {};
#else
    if (localtime_r(&t, &local) == nullptr) return {};
#endif
    std::ostringstream oss;
    oss << std::put_time(&local, "%Y-%m-%d %H:%M:%S")
        << '.' << std::setw(3) << std::setfill('0') << ms.count();
    return oss.str();
}

void Logger::emitLocked(LogLevel level, const std::string& message) {
    const std::string line = timestamp() + " [" + levelName(level) + "] " + message + '\n';

    if (m_console.load(std::memory_order_relaxed)) {
        if (level >= LogLevel::Warn)
            std::cerr << line << std::flush;
        else
            std::cout << line << std::flush;
    }

    if (m_fileOpen && m_file.is_open()) {
        m_file << line;
        m_file.flush();
    }
}

} // namespace qmem
