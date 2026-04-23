# Shamir's Secret Sharing

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.cppreference.com/w/cpp/20)

A secure implementation of **Shamir's (k, n) threshold secret sharing scheme** in both Python and C++20, based on Adi Shamir's seminal 1979 paper ["How to Share a Secret"](https://dl.acm.org/doi/10.1145/359168.359176).

## Overview

Shamir's Secret Sharing allows you to split a secret into `n` pieces (shares) such that:

- **Any `k` or more shares** can reconstruct the original secret
- **Any `k-1` or fewer shares** reveal *absolutely nothing* about the secret

This is achieved through polynomial interpolation over finite fields, providing **information-theoretic security** — the security doesn't depend on computational assumptions.

## Use Cases

- **Key Management**: Protect cryptographic keys with redundancy and security
- **Multi-party Authorization**: Require multiple parties to cooperate (e.g., 3-of-5 executives to sign a check)
- **Distributed Backups**: Store shares in different locations; survive loss of some shares
- **Dead Man's Switch**: Release secrets only when enough parties agree
- **Hierarchical Access**: Give different weight to different parties (CEO gets 3 shares, managers get 1)

## Features

- ✅ **Information-theoretic security** — provably secure against any computational attack
- ✅ **Flexible thresholds** — any (k, n) combination where 2 ≤ k ≤ n
- ✅ **Share serialization** — export/import shares as hex strings
- ✅ **Byte data support** — share arbitrary binary data, not just numbers
- ✅ **No dependencies** — pure Python / standard C++20
- ✅ **Cryptographically secure randomness** — uses `secrets` (Python) / `std::random_device` (C++)

## Quick Start

### Python

```python
from shamir import SecretSharer

# Create a 3-of-5 threshold scheme
sharer = SecretSharer(k=3, n=5)

# Split a numeric secret
shares = sharer.split(12345)
print(f"Generated {len(shares)} shares")

# Reconstruct with any 3 shares
secret = sharer.combine(shares[:3])
print(f"Recovered: {secret}")  # 12345

# Split a string
str_shares = sharer.split_string("TOP SECRET MESSAGE")
message = sharer.combine_string([s[:3] for s in str_shares])
print(f"Recovered: {message}")  # "TOP SECRET MESSAGE"
```

### C++20

```cpp
#include "shamir.hpp"

int main() {
    using namespace shamir;
    
    // Create a 3-of-5 threshold scheme
    SecretSharer sharer(3, 5);
    
    // Split a numeric secret
    auto shares = sharer.split(12345);
    
    // Reconstruct with any 3 shares
    std::vector<Share> subset(shares.begin(), shares.begin() + 3);
    auto secret = sharer.combine(subset);
    std::cout << "Recovered: " << secret << "\n";  // 12345
    
    // Split a string
    auto str_shares = sharer.split_string("TOP SECRET");
    auto message = sharer.combine_string(str_shares, 3);
    std::cout << "Recovered: " << message << "\n";  // "TOP SECRET"
}
```

## Installation

### Python

```bash
cd python
pip install .

# Or install in development mode
pip install -e .
```

### C++

Header-only library — just copy `include/shamir.hpp` to your project, or use CMake:

```bash
cd cpp
mkdir build && cd build
cmake ..
make
sudo make install  # Optional: install system-wide
```

Then in your CMakeLists.txt:

```cmake
find_package(shamir REQUIRED)
target_link_libraries(your_target PRIVATE shamir::shamir)
```

## API Reference

### Python API

#### `SecretSharer` Class

```python
class SecretSharer:
    def __init__(self, k: int, n: int, prime: int = None):
        """
        Create a secret sharer.
        
        Args:
            k: Minimum shares to reconstruct (threshold)
            n: Total number of shares to generate
            prime: Optional fixed prime modulus
        """
    
    def split(self, secret: int) -> List[Share]:
        """Split an integer secret into n shares."""
    
    def combine(self, shares: Sequence[Share]) -> int:
        """Combine k+ shares to reconstruct the secret."""
    
    def split_string(self, text: str) -> List[List[Share]]:
        """Split a string into shares (one list per character)."""
    
    def combine_string(self, shares: List[Sequence[Share]]) -> str:
        """Reconstruct a string from shares."""
    
    def split_bytes(self, data: bytes) -> List[List[Share]]:
        """Split bytes into shares."""
    
    def combine_bytes(self, shares: List[Sequence[Share]]) -> bytes:
        """Reconstruct bytes from shares."""
```

#### `Share` Dataclass

```python
@dataclass(frozen=True)
class Share:
    x: int      # X-coordinate (share index)
    y: int      # Y-coordinate (polynomial value)
    prime: int  # Prime modulus
    
    def to_hex(self) -> str:
        """Serialize to hex string 'x:y:prime'."""
    
    @classmethod
    def from_hex(cls, hex_str: str) -> Share:
        """Deserialize from hex string."""
```

#### Free Functions

```python
def generate_shares(secret: int, k: int, n: int, prime: int = None) -> List[Share]
def reconstruct_secret(shares: Sequence[Share]) -> int
def share_bytes(data: bytes, k: int, n: int) -> List[List[Share]]
def reconstruct_bytes(shares: List[Sequence[Share]]) -> bytes
def generate_prime(min_val: int) -> int
```

### C++ API

#### `SecretSharer` Class

```cpp
class SecretSharer {
public:
    SecretSharer(size_t k, size_t n, Prime prime = 0);
    
    size_t threshold() const noexcept;
    size_t total_shares() const noexcept;
    
    std::vector<Share> split(Value secret) const;
    
    template<std::ranges::input_range R>
    Value combine(R&& shares) const;
    
    std::vector<std::vector<Share>> split_string(std::string_view text) const;
    std::string combine_string(const std::vector<std::vector<Share>>& shares, 
                               size_t num_shares) const;
    
    std::vector<std::vector<Share>> split_bytes(std::span<const uint8_t> data) const;
    std::vector<uint8_t> combine_bytes(const std::vector<std::vector<Share>>& shares,
                                       size_t num_shares) const;
};
```

#### `Share` Struct

```cpp
struct Share {
    Value x;
    Value y;
    Prime prime;
    
    auto operator<=>(const Share&) const = default;
    
    std::pair<Value, Value> to_pair() const noexcept;
    std::string to_hex() const;
    static Share from_hex(std::string_view hex_str);
};
```

#### Free Functions

```cpp
Prime generate_prime(int64_t min_val) noexcept;

std::vector<Share> generate_shares(Value secret, size_t k, size_t n, Prime prime = 0);

template<std::ranges::input_range R>
Value reconstruct_secret(R&& shares);

std::vector<std::vector<Share>> share_bytes(std::span<const uint8_t> data,
                                            size_t k, size_t n, Prime prime = 0);

std::vector<uint8_t> reconstruct_bytes(const std::vector<std::vector<Share>>& shares);
```

## Examples

### Basic Numeric Secret

```python
# Python
from shamir import generate_shares, reconstruct_secret

shares = generate_shares(secret=42, k=3, n=5)
secret = reconstruct_secret(shares[1:4])  # Any 3 shares work
```

```cpp
// C++
auto shares = shamir::generate_shares(42, 3, 5);
std::vector<shamir::Share> subset(shares.begin() + 1, shares.begin() + 4);
auto secret = shamir::reconstruct_secret(subset);
```

### Share Serialization (Storage/Transmission)

```python
# Python
shares = generate_shares(12345, 2, 3)

# Serialize
hex_strings = [share.to_hex() for share in shares]
# e.g., ['1:2f:1f41', '2:5e:1f41', '3:8d:1f41']

# Deserialize
restored = [Share.from_hex(h) for h in hex_strings]
```

```cpp
// C++
auto shares = shamir::generate_shares(12345, 2, 3);

// Serialize
std::vector<std::string> hex_strings;
for (const auto& share : shares) {
    hex_strings.push_back(share.to_hex());
}

// Deserialize
std::vector<shamir::Share> restored;
for (const auto& hex : hex_strings) {
    restored.push_back(shamir::Share::from_hex(hex));
}
```

### Hierarchical Access (From Shamir's Paper)

Implement company check signing where different roles have different authority:

```python
from shamir import generate_shares, reconstruct_secret

# 3-of-n threshold
signing_key = 987654
shares = generate_shares(signing_key, k=3, n=10)

# Distribute shares by role:
president_shares = shares[0:3]    # 3 shares - can sign alone
vp_shares = shares[3:5]           # 2 shares - needs 1 more
exec_shares = shares[5:10]        # 1 share each - needs 2 more

# President alone
assert reconstruct_secret(president_shares) == signing_key

# VP + any executive
assert reconstruct_secret(vp_shares + [exec_shares[0]]) == signing_key

# Any 3 executives
assert reconstruct_secret(exec_shares[0:3]) == signing_key
```

## Testing

### Python

```bash
cd python
python -m pytest tests/ -v
# Or without pytest:
python tests/test_shamir.py
```

### C++

```bash
cd cpp/build
make shamir_tests
./shamir_tests
```

## Security Considerations

1. **Prime Selection**: The prime modulus is auto-generated to be larger than both the secret and `n`. For very large secrets, consider breaking them into blocks.

2. **Randomness**: Both implementations use cryptographically secure random number generators.

3. **Share Distribution**: Shares should be distributed through secure channels and stored separately.

4. **k-1 Security**: Information-theoretically, `k-1` shares reveal exactly zero bits of information about the secret. This is provable, not just computational.

5. **Side Channels**: These implementations don't protect against timing attacks. For high-security applications, consider constant-time implementations.

## Algorithm Details

The scheme uses polynomial interpolation over a finite field GF(p):

1. **Sharing**: 
   - Choose a random polynomial `q(x)` of degree `k-1` where `q(0) = secret`
   - Generate shares as `(i, q(i) mod p)` for `i = 1, 2, ..., n`

2. **Reconstruction**:
   - Use Lagrange interpolation to find `q(0)` from any `k` points
   - `q(0) = Σ y_i × L_i(0)` where `L_i(0) = Π (0 - x_j) / (x_i - x_j)` for `j ≠ i`

## Project Structure

```
shamir_lib/
├── README.md
├── python/
│   ├── pyproject.toml
│   ├── shamir/
│   │   ├── __init__.py
│   │   └── core.py
│   └── tests/
│       └── test_shamir.py
└── cpp/
    ├── CMakeLists.txt
    ├── include/
    │   └── shamir.hpp
    ├── examples/
    │   └── example.cpp
    ├── tests/
    │   └── test_shamir.cpp
    └── cmake/
        └── shamirConfig.cmake.in
```

## License

MIT License — see [LICENSE](LICENSE) for details.

## References

- Shamir, Adi. "How to share a secret." *Communications of the ACM* 22.11 (1979): 612-613.
- [Wikipedia: Shamir's Secret Sharing](https://en.wikipedia.org/wiki/Shamir%27s_Secret_Sharing)
- Blakley, G.R. "Safeguarding cryptographic keys." *Proceedings of AFIPS* (1979).

## Contributing

Contributions are welcome! Please feel free to submit issues and pull requests.
