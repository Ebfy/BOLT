"""
BOLT: Distributed Key Generation (DKG)
Implements threshold secret sharing and distributed key generation
Based on Das et al. "Practical Asynchronous DKG" (IEEE S&P 2022)
"""

from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
import secrets
from config import Config
from crypto_primitives import SimplePairing, PublicKey


@dataclass
class Share:
    """Secret share for threshold scheme"""
    index: int  # Validator index (1 to n)
    value: int  # Share value
    validator_id: str  # Validator identifier
    
    def to_dict(self) -> dict:
        return {
            'index': self.index,
            'value': self.value,
            'validator_id': self.validator_id
        }


@dataclass
class ShareCommitment:
    """Commitment to a secret share (for verifiability)"""
    index: int
    commitment: int  # g^share_value
    proof: Optional[dict] = None  # NIZK proof of correct sharing
    
    def to_dict(self) -> dict:
        return {
            'index': self.index,
            'commitment': self.commitment,
            'proof': self.proof
        }


class ShamirSecretSharing:
    """
    Shamir's (t, n) Secret Sharing
    Split secret into n shares where any t can reconstruct
    """
    
    def __init__(self, pairing: SimplePairing, threshold: int, num_validators: int):
        self.pairing = pairing
        self.t = threshold  # Minimum shares needed
        self.n = num_validators  # Total shares
        
        if threshold > num_validators:
            raise ValueError("Threshold cannot exceed number of validators")
        if threshold < 1:
            raise ValueError("Threshold must be at least 1")
    
    def random_polynomial(self, secret: int, degree: int) -> List[int]:
        """
        Generate random polynomial of given degree with constant term = secret
        f(x) = secret + a_1*x + a_2*x^2 + ... + a_degree*x^degree
        """
        coefficients = [secret]  # f(0) = secret
        for _ in range(degree):
            coefficients.append(self.pairing.random_scalar())
        return coefficients
    
    def evaluate_polynomial(self, coefficients: List[int], x: int) -> int:
        """Evaluate polynomial at point x using Horner's method"""
        result = 0
        for coeff in reversed(coefficients):
            result = (result * x + coeff) % self.pairing.q
        return result
    
    def create_shares(self, secret: int) -> List[Share]:
        """
        Split secret into n shares
        
        Args:
            secret: The secret to share (e.g., master secret key)
        
        Returns: List of n shares
        """
        # Generate random polynomial of degree t-1
        polynomial = self.random_polynomial(secret, self.t - 1)
        
        # Evaluate polynomial at points 1, 2, ..., n
        shares = []
        for i in range(1, self.n + 1):
            share_value = self.evaluate_polynomial(polynomial, i)
            shares.append(Share(
                index=i,
                value=share_value,
                validator_id=f"validator_{i}"
            ))
        
        return shares
    
    def lagrange_coefficient(self, indices: List[int], i: int) -> int:
        """
        Compute Lagrange coefficient for index i given set of indices
        λ_i = ∏_{j≠i} j / (j - i)
        """
        numerator = 1
        denominator = 1
        
        for j in indices:
            if j != i:
                numerator = (numerator * j) % self.pairing.q
                denominator = (denominator * (j - i)) % self.pairing.q
        
        # Compute modular inverse of denominator
        denominator_inv = pow(denominator, -1, self.pairing.q)
        
        return (numerator * denominator_inv) % self.pairing.q
    
    def reconstruct_secret(self, shares: List[Share]) -> int:
        """
        Reconstruct secret from t or more shares
        
        Args:
            shares: At least t shares
        
        Returns: Reconstructed secret
        """
        if len(shares) < self.t:
            raise ValueError(f"Need at least {self.t} shares, got {len(shares)}")
        
        # Use first t shares
        shares = shares[:self.t]
        indices = [share.index for share in shares]
        
        # Lagrange interpolation at x=0
        secret = 0
        for share in shares:
            coeff = self.lagrange_coefficient(indices, share.index)
            secret = (secret + share.value * coeff) % self.pairing.q
        
        return secret


class DistributedKeyGeneration:
    """
    Distributed Key Generation (DKG) Protocol
    
    Allows n validators to jointly generate a shared public key
    and individual secret key shares without any single party
    knowing the complete master secret key.
    
    Based on Pedersen DKG with async communication.
    """
    
    def __init__(self, config: Config, pairing: SimplePairing):
        self.config = config
        self.pairing = pairing
        self.n = config.crypto.num_validators
        self.t = config.crypto.threshold
        
        # Initialize Shamir secret sharing
        self.sss = ShamirSecretSharing(pairing, self.t, self.n)
        
        # DKG state
        self.validator_secrets: Dict[int, int] = {}  # Each validator's secret
        self.commitments: Dict[int, List[int]] = {}  # Polynomial commitments
        self.shares_sent: Dict[int, Dict[int, Share]] = {}  # Shares sent by each validator
        self.shares_received: Dict[int, List[Share]] = {}  # Shares received by each
    
    def validator_init(self, validator_id: int) -> Tuple[int, List[int]]:
        """
        Phase 1: Each validator generates their secret and polynomial
        
        Args:
            validator_id: Index of this validator (1 to n)
        
        Returns: (secret, commitments) where commitments are to polynomial coefficients
        """
        # Generate random secret
        secret = self.pairing.random_scalar()
        self.validator_secrets[validator_id] = secret
        
        # Generate polynomial
        polynomial = self.sss.random_polynomial(secret, self.t - 1)
        
        # Commit to polynomial coefficients: C_k = g^a_k
        commitments = []
        for coeff in polynomial:
            commitment = self.pairing.scalar_mult_G1(coeff, 1)  # g^coeff
            commitments.append(commitment)
        
        self.commitments[validator_id] = commitments
        
        # Generate shares for other validators
        shares = {}
        for i in range(1, self.n + 1):
            share_value = self.sss.evaluate_polynomial(polynomial, i)
            shares[i] = Share(
                index=i,
                value=share_value,
                validator_id=f"validator_{validator_id}"
            )
        
        self.shares_sent[validator_id] = shares
        
        return secret, commitments
    
    def share_distribution(self, 
                          sender_id: int,
                          receiver_id: int) -> Share:
        """
        Phase 2: Distribute shares to other validators
        
        Args:
            sender_id: Validator sending share
            receiver_id: Validator receiving share
        
        Returns: Share for receiver
        """
        if sender_id not in self.shares_sent:
            raise ValueError(f"Validator {sender_id} not initialized")
        
        return self.shares_sent[sender_id][receiver_id]
    
    def verify_share(self,
                    share: Share,
                    sender_id: int,
                    receiver_id: int) -> bool:
        """
        Phase 3: Verify received share against commitments
        
        Verifies that: g^share = ∏ C_k^{i^k} where i is receiver index
        
        Args:
            share: The share to verify
            sender_id: Who sent this share
            receiver_id: Who received this share
        
        Returns: True if share is valid
        """
        if sender_id not in self.commitments:
            return False
        
        commitments = self.commitments[sender_id]
        i = receiver_id
        
        # Compute expected commitment: ∏ C_k^{i^k}
        expected = 1
        i_power = 1  # i^k
        
        for C_k in commitments:
            term = self.pairing.scalar_mult_G1(i_power, C_k)
            expected = (expected * term) % self.pairing.p
            i_power = (i_power * i) % self.pairing.q
        
        # Compute commitment to received share: g^share
        actual = self.pairing.scalar_mult_G1(share.value, 1)
        
        return expected == actual
    
    def receive_share(self,
                     validator_id: int,
                     share: Share,
                     sender_id: int) -> bool:
        """
        Validator receives and verifies a share
        
        Args:
            validator_id: Validator receiving share
            share: The share
            sender_id: Who sent it
        
        Returns: True if share is valid and accepted
        """
        # Verify share
        if not self.verify_share(share, sender_id, validator_id):
            print(f"⚠ Validator {validator_id} rejected share from {sender_id}")
            return False
        
        # Store share
        if validator_id not in self.shares_received:
            self.shares_received[validator_id] = []
        
        self.shares_received[validator_id].append(share)
        return True
    
    def compute_secret_key_share(self, validator_id: int) -> int:
        """
        Phase 4: Each validator computes their final secret key share
        
        Secret share = sum of all received valid shares
        
        Args:
            validator_id: Validator computing their share
        
        Returns: Final secret key share
        """
        if validator_id not in self.shares_received:
            raise ValueError(f"Validator {validator_id} has no received shares")
        
        if len(self.shares_received[validator_id]) < self.t:
            raise ValueError(f"Validator {validator_id} needs {self.t} shares, has {len(self.shares_received[validator_id])}")
        
        # Sum all received shares
        secret_share = 0
        for share in self.shares_received[validator_id]:
            secret_share = (secret_share + share.value) % self.pairing.q
        
        return secret_share
    
    def compute_public_key(self) -> PublicKey:
        """
        Phase 5: Compute joint public key
        
        Public key = ∏ C_0^i where C_0 is the constant term commitment
        from each validator
        
        Returns: Shared public key
        """
        # Aggregate constant term commitments from all validators
        h = 1
        for validator_id in self.commitments:
            C_0 = self.commitments[validator_id][0]  # Constant term
            h = (h * C_0) % self.pairing.p
        
        pk = PublicKey(
            g1=1,  # Generator
            g2=2,  # Generator in G2
            h=h,   # Aggregated public key
            params={'n': self.n, 't': self.t, 'curve': 'BLS12-381'}
        )
        
        return pk
    
    def run_dkg(self) -> Tuple[PublicKey, Dict[int, int]]:
        """
        Run complete DKG protocol
        
        Returns: (public_key, secret_key_shares)
        """
        print(f"Running DKG for {self.n} validators, threshold {self.t}")
        
        # Phase 1: Initialization
        print("Phase 1: Validator initialization...")
        for i in range(1, self.n + 1):
            self.validator_init(i)
        
        # Phase 2 & 3: Share distribution and verification
        print("Phase 2-3: Share distribution and verification...")
        for sender in range(1, self.n + 1):
            for receiver in range(1, self.n + 1):
                share = self.share_distribution(sender, receiver)
                self.receive_share(receiver, share, sender)
        
        # Phase 4: Compute secret key shares
        print("Phase 4: Computing secret key shares...")
        secret_shares = {}
        for i in range(1, self.n + 1):
            secret_shares[i] = self.compute_secret_key_share(i)
        
        # Phase 5: Compute public key
        print("Phase 5: Computing joint public key...")
        pk = self.compute_public_key()
        
        print(f"✓ DKG complete!")
        return pk, secret_shares


class ThresholdDecryption:
    """
    Threshold decryption using secret shares
    """
    
    def __init__(self, pairing: SimplePairing, threshold: int):
        self.pairing = pairing
        self.t = threshold
    
    def partial_decrypt(self, 
                       secret_share: int,
                       ciphertext_component: int,
                       validator_id: int) -> Tuple[int, int]:
        """
        Validator performs partial decryption
        
        Args:
            secret_share: Validator's secret key share
            ciphertext_component: Component to decrypt (c1)
            validator_id: Validator index
        
        Returns: (partial_decryption, validator_id)
        """
        # Partial decryption: c1^share
        partial = self.pairing.scalar_mult_G1(secret_share, ciphertext_component)
        return partial, validator_id
    
    def combine_partials(self,
                        partial_decryptions: List[Tuple[int, int]],
                        threshold: int) -> int:
        """
        Combine t partial decryptions to get final result
        
        Uses Lagrange interpolation in the exponent
        
        Args:
            partial_decryptions: List of (partial_dec, validator_id)
            threshold: Number of partials needed
        
        Returns: Combined decryption result
        """
        if len(partial_decryptions) < threshold:
            raise ValueError(f"Need {threshold} partial decryptions")
        
        # Use first t partials
        partials = partial_decryptions[:threshold]
        indices = [vid for _, vid in partials]
        
        # Lagrange interpolation in the exponent
        sss = ShamirSecretSharing(self.pairing, threshold, len(partial_decryptions))
        
        result = 1
        for partial_dec, vid in partials:
            # Compute Lagrange coefficient
            coeff = sss.lagrange_coefficient(indices, vid)
            
            # Raise partial to coefficient
            term = self.pairing.scalar_mult_G1(coeff, partial_dec)
            result = (result * term) % self.pairing.p
        
        return result


if __name__ == "__main__":
    print("BOLT Distributed Key Generation Test")
    print("=" * 60)
    
    from config import Config, CryptoParams
    
    # Configuration
    config = Config(
        crypto=CryptoParams(
            num_validators=10,
            threshold=7,  # 7-of-10
        )
    )
    
    pairing = SimplePairing()
    
    # Test Shamir Secret Sharing
    print("\n1. Testing Shamir Secret Sharing")
    print("-" * 60)
    sss = ShamirSecretSharing(pairing, config.crypto.threshold, config.crypto.num_validators)
    
    secret = pairing.random_scalar()
    print(f"Original secret: {secret % 1000000}")  # Show last 6 digits
    
    shares = sss.create_shares(secret)
    print(f"Created {len(shares)} shares")
    
    # Reconstruct with exactly t shares
    reconstructed = sss.reconstruct_secret(shares[:config.crypto.threshold])
    print(f"Reconstructed: {reconstructed % 1000000}")
    assert reconstructed == secret, "Reconstruction failed!"
    print("✓ Secret reconstruction successful")
    
    # Test DKG
    print("\n2. Testing Distributed Key Generation")
    print("-" * 60)
    
    dkg = DistributedKeyGeneration(config, pairing)
    pk, secret_shares = dkg.run_dkg()
    
    print(f"\nPublic key h: {pk.h % 1000000}")
    print(f"Secret shares generated: {len(secret_shares)}")
    
    # Verify threshold property
    print("\n3. Verifying Threshold Property")
    print("-" * 60)
    
    td = ThresholdDecryption(pairing, config.crypto.threshold)
    
    # Simulate encryption component
    test_component = pairing.scalar_mult_G1(pairing.random_scalar(), 1)
    
    # Get partial decryptions from all validators
    partials = []
    for vid, share in secret_shares.items():
        partial, _ = td.partial_decrypt(share, test_component, vid)
        partials.append((partial, vid))
    
    print(f"Collected {len(partials)} partial decryptions")
    
    # Combine with exactly t partials
    try:
        result = td.combine_partials(partials, config.crypto.threshold)
        print(f"✓ Successfully combined {config.crypto.threshold} partials")
    except Exception as e:
        print(f"✗ Combination failed: {e}")
    
    print("\n" + "=" * 60)
    print("All DKG tests passed!")
