#pragma once

#include <string>
#include <mutex>
#include <fstream>
#include <atomic>
#include "result.hpp"

namespace qmem {

/**
 * @brief Severity levels for Logger. Higher value = more severe.
 */
enum class LogLevel : int {
    Debug = 0,
    Info  = 1,
    Warn  = 2,
    Error = 3
};

/**
 * @brief Lightweight thread-safe singleton logger with console and file sinks.
 *
 * @details Messages below the configured minimum level are discarded.
 *          Default: Info, console on, no file. Call setFile() to enable a file sink.
 *
 * @code
 *   qmem::Logger::Instance().setLevel(qmem::LogLevel::Debug);
 *   qmem::Logger::Instance().info("ready");
 * @endcode
 */
class Logger {
public:
    /**
     * @brief Access the process-wide logger instance.
     */
    static Logger& Instance();

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    /**
     * @brief Set the minimum level that will be emitted (inclusive).
     */
    void setLevel(LogLevel level);

    /**
     * @brief Current minimum log level.
     */
    LogLevel level() const;

    /**
     * @brief Enable or disable console output (stdout for Debug/Info, stderr for Warn/Error).
     */
    void setConsoleEnabled(bool enabled);

    /**
     * @brief Whether console sink is enabled.
     */
    bool consoleEnabled() const;

    /**
     * @brief Open @p path for append and enable the file sink.
     * @return Result<void>; Error if the file cannot be opened.
     */
    Result<void> setFile(const std::string& path);

    /**
     * @brief Close the file sink if open.
     */
    void closeFile();

    /**
     * @brief True if a file sink is currently open.
     */
    bool fileEnabled() const;

    /**
     * @brief Emit @p message at @p level (subject to filtering).
     */
    void log(LogLevel level, const std::string& message);

    /** @brief Log at Debug level. */
    void debug(const std::string& message);

    /** @brief Log at Info level. */
    void info(const std::string& message);

    /** @brief Log at Warn level. */
    void warn(const std::string& message);

    /** @brief Log at Error level. */
    void error(const std::string& message);

    /**
     * @brief Log a structured Error at Error level via Error::toString().
     */
    void error(const Error& err);

private:
    Logger();
    ~Logger();

    void emitLocked(LogLevel level, const std::string& message);
    static const char* levelName(LogLevel level);
    static std::string timestamp();

    mutable std::mutex m_mutex;
    std::atomic<int>   m_level;
    std::atomic<bool>  m_console;
    std::ofstream      m_file;
    bool               m_fileOpen;
};

} // namespace qmem
