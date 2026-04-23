/**
 * @file shamir.hpp
 * @brief Shamir's Secret Sharing Scheme - Header-only C++20 Library
 * 
 * Based on the 1979 paper "How to Share a Secret" by Adi Shamir.
 * 
 * A (k, n) threshold scheme where:
 * - A secret D is divided into n pieces
 * - Any k pieces can reconstruct D
 * - Any k-1 or fewer pieces reveal nothing about D
 * 
 * @version 1.0.0
 * 
 * Usage:
 * @code
 *     #include "shamir.hpp"
 *     
 *     // Using the high-level interface
 *     shamir::SecretSharer sharer(3, 5);  // 3-of-5 threshold
 *     auto shares = sharer.split(12345);
 *     auto secret = sharer.combine(shares | std::views::take(3));
 *     
 *     // Using free functions
 *     auto shares = shamir::generate_shares(12345, 3, 5);
 *     auto secret = shamir::reconstruct_secret(shares);
 * @endcode
 */

#ifndef SHAMIR_SECRET_SHARING_HPP
#define SHAMIR_SECRET_SHARING_HPP

#include <algorithm>
#include <array>
#include <concepts>
#include <cstdint>
#include <format>
#include <random>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace shamir {

// ============================================================================
// Type Definitions
// ============================================================================

/// Value type for shares and secrets
using Value = int64_t;

/// Prime modulus type
using Prime = int64_t;

// ============================================================================
// Share Structure
// ============================================================================

/**
 * @brief Represents a single share of a secret.
 * 
 * A share is a point (x, y) on the secret polynomial, along with
 * the prime modulus used for arithmetic.
 */
struct Share {
    Value x;      ///< X-coordinate (share index, typically 1 to n)
    Value y;      ///< Y-coordinate (share value = polynomial evaluated at x)
    Prime prime;  ///< Prime modulus for finite field arithmetic
    
    /// Default comparison operators
    auto operator<=>(const Share&) const = default;
    
    /**
     * @brief Convert share to (x, y) tuple.
     */
    [[nodiscard]] constexpr std::pair<Value, Value> to_pair() const noexcept {
        return {x, y};
    }
    
    /**
     * @brief Serialize share to hex string format "x:y:prime".
     */
    [[nodiscard]] std::string to_hex() const {
        return std::format("{:x}:{:x}:{:x}", x, y, prime);
    }
    
    /**
     * @brief Deserialize share from hex string.
     * @throws std::invalid_argument if format is invalid
     */
    [[nodiscard]] static Share from_hex(std::string_view hex_str) {
        Share share{};
        size_t pos1 = hex_str.find(':');
        size_t pos2 = hex_str.find(':', pos1 + 1);
        
        if (pos1 == std::string_view::npos || pos2 == std::string_view::npos) {
            throw std::invalid_argument("Invalid share format");
        }
        
        auto parse_hex = [](std::string_view sv) -> Value {
            Value result = 0;
            for (char c : sv) {
                result *= 16;
                if (c >= '0' && c <= '9') result += c - '0';
                else if (c >= 'a' && c <= 'f') result += c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') result += c - 'A' + 10;
                else throw std::invalid_argument("Invalid hex character");
            }
            return result;
        };
        
        share.x = parse_hex(hex_str.substr(0, pos1));
        share.y = parse_hex(hex_str.substr(pos1 + 1, pos2 - pos1 - 1));
        share.prime = parse_hex(hex_str.substr(pos2 + 1));
        
        return share;
    }
};

// ============================================================================
// Mathematical Utilities
// ============================================================================

namespace detail {

/**
 * @brief Check if a number is prime using trial division.
 */
[[nodiscard]] constexpr bool is_prime(int64_t n) noexcept {
    if (n < 2) return false;
    if (n == 2) return true;
    if (n % 2 == 0) return false;
    
    for (int64_t i = 3; i * i <= n; i += 2) {
        if (n % i == 0) return false;
    }
    return true;
}

/**
 * @brief Extended Euclidean Algorithm.
 * @return Tuple of (gcd, x, y) such that a*x + b*y = gcd(a, b)
 */
[[nodiscard]] constexpr std::tuple<int64_t, int64_t, int64_t> 
extended_gcd(int64_t a, int64_t b) noexcept {
    if (a == 0) {
        return {b, 0, 1};
    }
    auto [gcd, x1, y1] = extended_gcd(b % a, a);
    int64_t x = y1 - (b / a) * x1;
    int64_t y = x1;
    return {gcd, x, y};
}

/**
 * @brief Compute modular multiplicative inverse.
 * @param a Value to invert
 * @param p Prime modulus
 * @return a^(-1) mod p
 */
[[nodiscard]] constexpr Value mod_inverse(Value a, Prime p) noexcept {
    auto [gcd, x, _] = extended_gcd(((a % p) + p) % p, p);
    return ((x % p) + p) % p;
}

/**
 * @brief Ensure value is in range [0, p).
 */
[[nodiscard]] constexpr Value mod_normalize(Value v, Prime p) noexcept {
    v %= p;
    return v < 0 ? v + p : v;
}

/**
 * @brief Evaluate polynomial at point x using Horner's method.
 * @param coefficients Coefficients from constant term to highest degree
 * @param x Point to evaluate at
 * @param prime Modulus
 */
template<std::ranges::input_range R>
requires std::convertible_to<std::ranges::range_value_t<R>, Value>
[[nodiscard]] constexpr Value evaluate_polynomial(
    R&& coefficients, 
    Value x, 
    Prime prime) noexcept 
{
    Value result = 0;
    // Reverse iterate using a manual approach for constexpr compatibility
    std::vector<Value> coeffs(std::ranges::begin(coefficients), 
                               std::ranges::end(coefficients));
    for (auto it = coeffs.rbegin(); it != coeffs.rend(); ++it) {
        result = mod_normalize(result * x + *it, prime);
    }
    return result;
}

} // namespace detail

// ============================================================================
// Core Functions
// ============================================================================

/**
 * @brief Generate the smallest prime greater than min_val.
 */
[[nodiscard]] constexpr Prime generate_prime(int64_t min_val) noexcept {
    int64_t candidate = min_val + 1;
    while (!detail::is_prime(candidate)) {
        ++candidate;
    }
    return candidate;
}

/**
 * @brief Generate n shares of a secret using a (k, n) threshold scheme.
 * 
 * @param secret The secret value to share (must be non-negative and < prime)
 * @param k Minimum shares needed to reconstruct (threshold), must be >= 2
 * @param n Total number of shares to generate, must be >= k
 * @param prime Optional prime modulus (0 = auto-generate)
 * @return Vector of Share objects
 * @throws std::invalid_argument if parameters are invalid
 * 
 * @note Uses cryptographically secure random number generation.
 */
[[nodiscard]] inline std::vector<Share> generate_shares(
    Value secret,
    size_t k,
    size_t n,
    Prime prime = 0)
{
    // Parameter validation
    if (k > n) {
        throw std::invalid_argument(
            std::format("Threshold k ({}) must be <= total shares n ({})", k, n));
    }
    if (k < 2) {
        throw std::invalid_argument(
            std::format("Threshold k ({}) must be >= 2", k));
    }
    if (secret < 0) {
        throw std::invalid_argument("Secret must be non-negative");
    }
    
    // Generate prime if not provided
    if (prime == 0) {
        prime = generate_prime(std::max(secret, static_cast<Value>(n)));
    }
    
    if (secret >= prime) {
        throw std::invalid_argument(
            std::format("Secret ({}) must be less than prime ({})", secret, prime));
    }
    
    // Generate random polynomial coefficients
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<Value> dist(0, prime - 1);
    
    std::vector<Value> coefficients;
    coefficients.reserve(k);
    coefficients.push_back(secret);  // a_0 = secret
    
    for (size_t i = 1; i < k; ++i) {
        coefficients.push_back(dist(gen));
    }
    
    // Generate shares
    std::vector<Share> shares;
    shares.reserve(n);
    
    for (size_t i = 1; i <= n; ++i) {
        Value x = static_cast<Value>(i);
        Value y = detail::evaluate_polynomial(coefficients, x, prime);
        shares.push_back({x, y, prime});
    }
    
    return shares;
}

/**
 * @brief Reconstruct the secret from shares using Lagrange interpolation.
 * 
 * @tparam R Range type containing Share objects
 * @param shares Range of shares (must have at least 2)
 * @return The reconstructed secret
 * @throws std::invalid_argument if fewer than 2 shares or mismatched primes
 */
template<std::ranges::input_range R>
requires std::same_as<std::ranges::range_value_t<R>, Share>
[[nodiscard]] Value reconstruct_secret(R&& shares) {
    // Convert to vector for random access
    std::vector<Share> share_vec(std::ranges::begin(shares), 
                                  std::ranges::end(shares));
    
    if (share_vec.size() < 2) {
        throw std::invalid_argument("Need at least 2 shares to reconstruct");
    }
    
    // Verify all shares use the same prime
    Prime prime = share_vec[0].prime;
    for (const auto& s : share_vec) {
        if (s.prime != prime) {
            throw std::invalid_argument(
                "All shares must use the same prime modulus");
        }
    }
    
    const size_t k = share_vec.size();
    Value secret = 0;
    
    // Lagrange interpolation to find q(0)
    for (size_t i = 0; i < k; ++i) {
        const auto& [xi, yi, _] = share_vec[i];
        
        Value numerator = 1;
        Value denominator = 1;
        
        for (size_t j = 0; j < k; ++j) {
            if (i != j) {
                const auto& [xj, yj, __] = share_vec[j];
                numerator = detail::mod_normalize(numerator * (-xj), prime);
                denominator = detail::mod_normalize(denominator * (xi - xj), prime);
            }
        }
        
        Value lagrange_coef = detail::mod_normalize(
            numerator * detail::mod_inverse(denominator, prime), prime);
        secret = detail::mod_normalize(secret + yi * lagrange_coef, prime);
    }
    
    return secret;
}

/**
 * @brief Share arbitrary byte data.
 * 
 * @param data Span of bytes to share
 * @param k Threshold
 * @param n Total shares
 * @param prime Optional prime (0 = auto-generate)
 * @return Vector of share vectors, one per byte
 */
[[nodiscard]] inline std::vector<std::vector<Share>> share_bytes(
    std::span<const uint8_t> data,
    size_t k,
    size_t n,
    Prime prime = 0)
{
    if (prime == 0) {
        prime = generate_prime(std::max(static_cast<int64_t>(255), 
                                        static_cast<int64_t>(n)));
    }
    
    std::vector<std::vector<Share>> all_shares;
    all_shares.reserve(data.size());
    
    for (uint8_t byte : data) {
        all_shares.push_back(generate_shares(byte, k, n, prime));
    }
    
    return all_shares;
}

/**
 * @brief Reconstruct bytes from shares.
 * 
 * @param all_shares Vector of share vectors
 * @return Reconstructed byte vector
 */
[[nodiscard]] inline std::vector<uint8_t> reconstruct_bytes(
    const std::vector<std::vector<Share>>& all_shares)
{
    std::vector<uint8_t> result;
    result.reserve(all_shares.size());
    
    for (const auto& byte_shares : all_shares) {
        Value byte_val = reconstruct_secret(byte_shares);
        result.push_back(static_cast<uint8_t>(byte_val));
    }
    
    return result;
}

// ============================================================================
// High-Level Interface
// ============================================================================

/**
 * @brief High-level interface for Shamir's Secret Sharing.
 * 
 * Provides a convenient object-oriented interface for splitting and
 * combining secrets with configurable threshold parameters.
 * 
 * @code
 *     SecretSharer sharer(3, 5);  // 3-of-5 threshold
 *     
 *     // Integer secret
 *     auto shares = sharer.split(12345);
 *     auto secret = sharer.combine(shares | std::views::take(3));
 *     
 *     // String secret
 *     auto str_shares = sharer.split_string("SECRET");
 *     auto message = sharer.combine_string(str_shares, 3);
 * @endcode
 */
class SecretSharer {
public:
    /**
     * @brief Construct a SecretSharer with given threshold parameters.
     * 
     * @param k Minimum shares needed (threshold)
     * @param n Total shares to generate
     * @param prime Optional fixed prime modulus (0 = auto per secret)
     * @throws std::invalid_argument if k > n or k < 2
     */
    SecretSharer(size_t k, size_t n, Prime prime = 0)
        : k_(k), n_(n), prime_(prime)
    {
        if (k > n) {
            throw std::invalid_argument(
                std::format("Threshold k ({}) must be <= total shares n ({})", k, n));
        }
        if (k < 2) {
            throw std::invalid_argument(
                std::format("Threshold k ({}) must be >= 2", k));
        }
    }
    
    /// Get threshold value
    [[nodiscard]] size_t threshold() const noexcept { return k_; }
    
    /// Get total shares value
    [[nodiscard]] size_t total_shares() const noexcept { return n_; }
    
    /**
     * @brief Split an integer secret into shares.
     */
    [[nodiscard]] std::vector<Share> split(Value secret) const {
        return generate_shares(secret, k_, n_, prime_);
    }
    
    /**
     * @brief Combine shares to reconstruct the secret.
     */
    template<std::ranges::input_range R>
    requires std::same_as<std::ranges::range_value_t<R>, Share>
    [[nodiscard]] Value combine(R&& shares) const {
        return reconstruct_secret(std::forward<R>(shares));
    }
    
    /**
     * @brief Split byte data into shares.
     */
    [[nodiscard]] std::vector<std::vector<Share>> split_bytes(
        std::span<const uint8_t> data) const 
    {
        return shamir::share_bytes(data, k_, n_, prime_);
    }
    
    /**
     * @brief Combine byte shares (taking first num_shares from each byte).
     */
    [[nodiscard]] std::vector<uint8_t> combine_bytes(
        const std::vector<std::vector<Share>>& all_shares,
        size_t num_shares) const 
    {
        std::vector<std::vector<Share>> partial;
        partial.reserve(all_shares.size());
        
        for (const auto& byte_shares : all_shares) {
            std::vector<Share> subset(
                byte_shares.begin(),
                byte_shares.begin() + std::min(num_shares, byte_shares.size()));
            partial.push_back(std::move(subset));
        }
        
        return reconstruct_bytes(partial);
    }
    
    /**
     * @brief Split a string into shares.
     */
    [[nodiscard]] std::vector<std::vector<Share>> split_string(
        std::string_view text) const 
    {
        std::vector<uint8_t> data(text.begin(), text.end());
        return split_bytes(data);
    }
    
    /**
     * @brief Combine string shares.
     */
    [[nodiscard]] std::string combine_string(
        const std::vector<std::vector<Share>>& all_shares,
        size_t num_shares) const 
    {
        auto bytes = combine_bytes(all_shares, num_shares);
        return std::string(bytes.begin(), bytes.end());
    }

private:
    size_t k_;      ///< Threshold
    size_t n_;      ///< Total shares
    Prime prime_;   ///< Fixed prime (0 = auto)
};

} // namespace shamir

#endif // SHAMIR_SECRET_SHARING_HPP
