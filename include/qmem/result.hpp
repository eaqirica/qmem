#pragma once

#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <string>
#include <utility>
#include <stdexcept>
#include <type_traits>
#include <new>
#include <cstdio>

namespace qmem {

/**
 * @brief Structured failure information for Result<T>.
 *
 * @details When a syscall fails, @c status holds the NTSTATUS. Local validation
 *          failures use @c status == 0 with a descriptive @c message.
 */
struct Error {
    NTSTATUS    status  = 0;
    std::string message;
    std::string context;

    /**
     * @brief Format as "[context] message (0xSTATUS)" for logging / diagnostics.
     */
    std::string toString() const {
        char hex[16];
        std::snprintf(hex, sizeof(hex), "0x%08lX", static_cast<unsigned long>(status));
        std::string out;
        if (!context.empty()) {
            out += '[';
            out += context;
            out += "] ";
        }
        out += message;
        if (status != 0) {
            out += " (";
            out += hex;
            out += ')';
        }
        return out;
    }
};

/**
 * @brief Build an Error with an NTSTATUS.
 */
inline Error MakeError(NTSTATUS status, std::string message, std::string context) {
    return Error{status, std::move(message), std::move(context)};
}

/**
 * @brief Build an Error for a local / non-NT failure (@c status == 0).
 */
inline Error MakeError(std::string message, std::string context) {
    return Error{0, std::move(message), std::move(context)};
}

/**
 * @brief Value-or-error container similar to std::expected (C++23), for C++17.
 *
 * @tparam T Contained success type. Use Result<void> for side-effect-only ops.
 *
 * @details On success, holds a T. On failure, holds an Error.
 *          Calling value() when isError() throws std::runtime_error.
 */
template<typename T>
class Result {
public:
    /**
     * @brief Construct a successful Result owning @p value.
     */
    static Result Ok(T value) {
        Result r;
        r.m_ok = true;
        new (&r.m_storage.value) T(std::move(value));
        return r;
    }

    /**
     * @brief Construct a failed Result owning @p error.
     */
    static Result Err(Error error) {
        Result r;
        r.m_ok = false;
        new (&r.m_storage.error) Error(std::move(error));
        return r;
    }

    Result(const Result& other) : m_ok(other.m_ok) {
        if (m_ok)
            new (&m_storage.value) T(other.m_storage.value);
        else
            new (&m_storage.error) Error(other.m_storage.error);
    }

    Result(Result&& other) noexcept(std::is_nothrow_move_constructible_v<T>)
        : m_ok(other.m_ok) {
        if (m_ok)
            new (&m_storage.value) T(std::move(other.m_storage.value));
        else
            new (&m_storage.error) Error(std::move(other.m_storage.error));
    }

    Result& operator=(const Result& other) {
        if (this == &other) return *this;
        destroy();
        m_ok = other.m_ok;
        if (m_ok)
            new (&m_storage.value) T(other.m_storage.value);
        else
            new (&m_storage.error) Error(other.m_storage.error);
        return *this;
    }

    Result& operator=(Result&& other) noexcept(std::is_nothrow_move_constructible_v<T>) {
        if (this == &other) return *this;
        destroy();
        m_ok = other.m_ok;
        if (m_ok)
            new (&m_storage.value) T(std::move(other.m_storage.value));
        else
            new (&m_storage.error) Error(std::move(other.m_storage.error));
        return *this;
    }

    ~Result() { destroy(); }

    /** @brief True if the Result holds a success value. */
    explicit operator bool() const { return m_ok; }

    /** @brief True if the Result holds a success value. */
    bool ok() const { return m_ok; }

    /** @brief True if the Result holds an Error. */
    bool isError() const { return !m_ok; }

    /**
     * @brief Access the success value.
     * @throws std::runtime_error if isError().
     */
    T& value() {
        if (!m_ok) throw std::runtime_error(m_storage.error.toString());
        return m_storage.value;
    }

    /**
     * @brief Access the success value (const).
     * @throws std::runtime_error if isError().
     */
    const T& value() const {
        if (!m_ok) throw std::runtime_error(m_storage.error.toString());
        return m_storage.value;
    }

    /**
     * @brief Return the success value, or @p fallback if isError().
     */
    T valueOr(T fallback) const {
        if (m_ok) return m_storage.value;
        return fallback;
    }

    /**
     * @brief Access the Error.
     * @throws std::runtime_error if ok().
     */
    const Error& error() const {
        if (m_ok) throw std::runtime_error("Result::error() called on Ok result");
        return m_storage.error;
    }

private:
    Result() : m_ok(false) {}

    void destroy() {
        if (m_ok)
            m_storage.value.~T();
        else
            m_storage.error.~Error();
    }

    union Storage {
        T     value;
        Error error;
        Storage() {}
        ~Storage() {}
    };

    bool    m_ok;
    Storage m_storage;
};

/**
 * @brief Void specialization — success carries no value.
 */
template<>
class Result<void> {
public:
    /** @brief Construct a successful empty Result. */
    static Result Ok() {
        Result r;
        r.m_ok = true;
        return r;
    }

    /** @brief Construct a failed Result owning @p error. */
    static Result Err(Error error) {
        Result r;
        r.m_ok = false;
        r.m_error = std::move(error);
        return r;
    }

    Result() = default;
    Result(const Result&) = default;
    Result(Result&&) noexcept = default;
    Result& operator=(const Result&) = default;
    Result& operator=(Result&&) noexcept = default;

    /** @brief True if the operation succeeded. */
    explicit operator bool() const { return m_ok; }

    /** @brief True if the operation succeeded. */
    bool ok() const { return m_ok; }

    /** @brief True if the Result holds an Error. */
    bool isError() const { return !m_ok; }

    /**
     * @brief Access the Error.
     * @throws std::runtime_error if ok().
     */
    const Error& error() const {
        if (m_ok) throw std::runtime_error("Result::error() called on Ok result");
        return m_error;
    }

private:
    bool  m_ok = false;
    Error m_error;
};

} // namespace qmem
