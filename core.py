"""
Core implementation of Shamir's Secret Sharing Scheme.

This module provides both functional and object-oriented interfaces
for splitting and combining secrets using polynomial interpolation
over finite fields.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import List, Tuple, Optional, Union, Sequence


@dataclass(frozen=True)
class Share:
    """
    Represents a single share of a secret.
    
    Attributes:
        x: The x-coordinate (share index)
        y: The y-coordinate (share value)
        prime: The prime modulus used
    """
    x: int
    y: int
    prime: int
    
    def to_tuple(self) -> Tuple[int, int]:
        """Convert to (x, y) tuple."""
        return (self.x, self.y)
    
    def to_hex(self) -> str:
        """Serialize share to hex string."""
        return f"{self.x:x}:{self.y:x}:{self.prime:x}"
    
    @classmethod
    def from_hex(cls, hex_str: str) -> "Share":
        """Deserialize share from hex string."""
        parts = hex_str.split(":")
        if len(parts) != 3:
            raise ValueError("Invalid share format")
        return cls(
            x=int(parts[0], 16),
            y=int(parts[1], 16),
            prime=int(parts[2], 16)
        )


def is_prime(n: int) -> bool:
    """Check if n is a prime number using trial division."""
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    for i in range(3, int(n**0.5) + 1, 2):
        if n % i == 0:
            return False
    return True


def generate_prime(min_val: int) -> int:
    """Generate the smallest prime number greater than min_val."""
    candidate = min_val + 1
    while not is_prime(candidate):
        candidate += 1
    return candidate


def _extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """Extended Euclidean Algorithm. Returns (gcd, x, y) where ax + by = gcd."""
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = _extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y


def _mod_inverse(a: int, p: int) -> int:
    """Compute modular multiplicative inverse of a modulo p."""
    _, x, _ = _extended_gcd(a % p, p)
    return (x % p + p) % p


def _evaluate_polynomial(coefficients: List[int], x: int, prime: int) -> int:
    """Evaluate polynomial at point x using Horner's method."""
    result = 0
    for coef in reversed(coefficients):
        result = (result * x + coef) % prime
    return result


def generate_shares(
    secret: int,
    k: int,
    n: int,
    prime: Optional[int] = None
) -> List[Share]:
    """
    Generate n shares of a secret using a (k, n) threshold scheme.
    
    Args:
        secret: The secret value to be shared (non-negative integer)
        k: Minimum number of shares needed to reconstruct (threshold)
        n: Total number of shares to generate
        prime: Optional prime modulus (auto-generated if not provided)
    
    Returns:
        List of Share objects
    
    Raises:
        ValueError: If parameters are invalid
    
    Example:
        >>> shares = generate_shares(1234, k=3, n=5)
        >>> len(shares)
        5
    """
    if k > n:
        raise ValueError(f"Threshold k ({k}) must be <= total shares n ({n})")
    if k < 2:
        raise ValueError(f"Threshold k ({k}) must be >= 2")
    if secret < 0:
        raise ValueError("Secret must be non-negative")
    
    # Generate prime if not provided
    if prime is None:
        prime = generate_prime(max(secret, n))
    
    if secret >= prime:
        raise ValueError(f"Secret ({secret}) must be less than prime ({prime})")
    
    # Generate random polynomial: q(x) = secret + a_1*x + ... + a_(k-1)*x^(k-1)
    coefficients = [secret]
    for _ in range(k - 1):
        coefficients.append(secrets.randbelow(prime))
    
    # Generate shares: D_i = q(i) for i = 1, 2, ..., n
    shares = []
    for i in range(1, n + 1):
        y = _evaluate_polynomial(coefficients, i, prime)
        shares.append(Share(x=i, y=y, prime=prime))
    
    return shares


def reconstruct_secret(shares: Sequence[Share]) -> int:
    """
    Reconstruct the secret from k or more shares using Lagrange interpolation.
    
    Args:
        shares: Sequence of Share objects (must have at least 2)
    
    Returns:
        The reconstructed secret
    
    Raises:
        ValueError: If fewer than 2 shares provided or primes don't match
    
    Example:
        >>> shares = generate_shares(1234, k=3, n=5)
        >>> reconstruct_secret(shares[:3])
        1234
    """
    if len(shares) < 2:
        raise ValueError("Need at least 2 shares to reconstruct")
    
    # Verify all shares use the same prime
    prime = shares[0].prime
    if not all(s.prime == prime for s in shares):
        raise ValueError("All shares must use the same prime modulus")
    
    k = len(shares)
    secret = 0
    
    # Lagrange interpolation to find q(0)
    for i in range(k):
        xi, yi = shares[i].x, shares[i].y
        
        numerator = 1
        denominator = 1
        
        for j in range(k):
            if i != j:
                xj = shares[j].x
                numerator = (numerator * (-xj)) % prime
                denominator = (denominator * (xi - xj)) % prime
        
        lagrange_coef = (numerator * _mod_inverse(denominator, prime)) % prime
        secret = (secret + yi * lagrange_coef) % prime
    
    return secret


def share_bytes(
    data: bytes,
    k: int,
    n: int,
    prime: Optional[int] = None
) -> List[List[Share]]:
    """
    Share arbitrary byte data using Shamir's scheme.
    
    Each byte is shared independently, producing a list of share lists.
    
    Args:
        data: The byte data to share
        k: Threshold for reconstruction
        n: Total number of shares
        prime: Optional prime modulus (auto-generated if not provided)
    
    Returns:
        List of share lists, one per byte. shares[byte_idx][share_idx]
    
    Example:
        >>> all_shares = share_bytes(b"HI", k=2, n=3)
        >>> len(all_shares)  # 2 bytes
        2
        >>> len(all_shares[0])  # 3 shares per byte
        3
    """
    if prime is None:
        prime = generate_prime(max(255, n))
    
    all_shares = []
    for byte in data:
        shares = generate_shares(byte, k, n, prime)
        all_shares.append(shares)
    
    return all_shares


def reconstruct_bytes(all_shares: List[Sequence[Share]]) -> bytes:
    """
    Reconstruct byte data from shares.
    
    Args:
        all_shares: List of share sequences, one per byte
    
    Returns:
        The reconstructed byte data
    
    Example:
        >>> all_shares = share_bytes(b"HI", k=2, n=3)
        >>> partial = [s[:2] for s in all_shares]  # Take 2 shares each
        >>> reconstruct_bytes(partial)
        b'HI'
    """
    result = []
    for byte_shares in all_shares:
        byte_val = reconstruct_secret(byte_shares)
        result.append(byte_val)
    return bytes(result)


class SecretSharer:
    """
    High-level interface for Shamir's Secret Sharing.
    
    This class provides a convenient object-oriented interface for
    splitting and combining secrets.
    
    Args:
        k: Minimum shares needed to reconstruct (threshold)
        n: Total number of shares to generate
        prime: Optional prime modulus (auto-generated per secret if not provided)
    
    Example:
        >>> sharer = SecretSharer(k=3, n=5)
        >>> shares = sharer.split(12345)
        >>> sharer.combine(shares[:3])
        12345
        
        >>> shares = sharer.split_string("SECRET MESSAGE")
        >>> sharer.combine_string(shares[:3])
        'SECRET MESSAGE'
    """
    
    def __init__(self, k: int, n: int, prime: Optional[int] = None):
        if k > n:
            raise ValueError(f"Threshold k ({k}) must be <= total shares n ({n})")
        if k < 2:
            raise ValueError(f"Threshold k ({k}) must be >= 2")
        
        self.k = k
        self.n = n
        self.prime = prime
    
    def split(self, secret: int) -> List[Share]:
        """
        Split an integer secret into n shares.
        
        Args:
            secret: Non-negative integer to share
        
        Returns:
            List of n Share objects
        """
        return generate_shares(secret, self.k, self.n, self.prime)
    
    def combine(self, shares: Sequence[Share]) -> int:
        """
        Combine shares to reconstruct the secret.
        
        Args:
            shares: At least k shares
        
        Returns:
            The reconstructed secret
        """
        if len(shares) < self.k:
            raise ValueError(f"Need at least {self.k} shares, got {len(shares)}")
        return reconstruct_secret(shares)
    
    def split_bytes(self, data: bytes) -> List[List[Share]]:
        """
        Split byte data into shares.
        
        Args:
            data: Bytes to share
        
        Returns:
            List of share lists (one per byte)
        """
        return share_bytes(data, self.k, self.n, self.prime)
    
    def combine_bytes(self, all_shares: List[Sequence[Share]]) -> bytes:
        """
        Combine byte shares to reconstruct data.
        
        Args:
            all_shares: Share lists (at least k shares per byte)
        
        Returns:
            Reconstructed bytes
        """
        return reconstruct_bytes(all_shares)
    
    def split_string(self, text: str, encoding: str = "utf-8") -> List[List[Share]]:
        """
        Split a string into shares.
        
        Args:
            text: String to share
            encoding: Text encoding (default: utf-8)
        
        Returns:
            List of share lists
        """
        return self.split_bytes(text.encode(encoding))
    
    def combine_string(
        self,
        all_shares: List[Sequence[Share]],
        encoding: str = "utf-8"
    ) -> str:
        """
        Combine shares to reconstruct a string.
        
        Args:
            all_shares: Share lists
            encoding: Text encoding (default: utf-8)
        
        Returns:
            Reconstructed string
        """
        return self.combine_bytes(all_shares).decode(encoding)
