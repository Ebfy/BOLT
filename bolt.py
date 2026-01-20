"""
BOLT: Batched Optimized Threshold Encryption for Blockchain Mempool Privacy
Main Protocol Implementation

Integrates: IBE + DKG + Batch Verification + Threshold Decryption
"""

from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
import time
import json

from config import Config, CryptoParams
from crypto_primitives import (
    SimplePairing, BonehFranklinIBE, BatchVerifier, 
    PublicKey, Ciphertext, NIZKProof
)
from dkg import DistributedKeyGeneration, ThresholdDecryption, Share


@dataclass
class Transaction:
    """Blockchain transaction"""
    tx_id: str
    sender: str
    receiver: str
    amount: float
    data: bytes
    timestamp: Optional[float] = None
    
    def to_bytes(self) -> bytes:
        """Serialize transaction"""
        return json.dumps({
            'tx_id': self.tx_id,
            'sender': self.sender,
            'receiver': self.receiver,
            'amount': self.amount,
            'data': self.data.hex(),
            'timestamp': self.timestamp
        }).encode()
    
    @classmethod
    def from_bytes(cls, data: bytes):
        """Deserialize transaction"""
        d = json.loads(data)
        return cls(
            tx_id=d['tx_id'],
            sender=d['sender'],
            receiver=d['receiver'],
            amount=d['amount'],
            data=bytes.fromhex(d['data']),
            timestamp=d.get('timestamp')
        )


@dataclass
class EncryptedTransaction:
    """Encrypted transaction for mempool"""
    tx_id: str
    ciphertext: Ciphertext
    proof: Optional[dict] = None  # NIZK proof
    block_id: str = ""  # Target block identity
    
    def size(self) -> int:
        """Total size in bytes"""
        size = len(self.tx_id.encode())
        size += self.ciphertext.size()
        if self.proof:
            size += len(json.dumps(self.proof).encode())
        return size


@dataclass
class BatchedBlock:
    """Batch of encrypted transactions for a block"""
    block_id: str
    encrypted_txs: List[EncryptedTransaction]
    aggregated_proof: Optional[dict] = None
    timestamp: float = 0.0
    
    def num_transactions(self) -> int:
        return len(self.encrypted_txs)
    
    def total_size(self) -> int:
        """Total size of batch in bytes"""
        size = sum(tx.size() for tx in self.encrypted_txs)
        if self.aggregated_proof:
            size += len(json.dumps(self.aggregated_proof).encode())
        return size


class BoltProtocol:
    """
    Main BOLT Protocol
    
    Phases:
    1. Setup: DKG to generate threshold keys
    2. Encryption: Users encrypt transactions for future blocks
    3. Batch Verification: Validators verify batch efficiently (O(log B))
    4. Threshold Decryption: Validators cooperatively decrypt after block finalized
    """
    
    def __init__(self, config: Config):
        self.config = config
        
        # Initialize cryptographic components
        self.pairing = SimplePairing(config.crypto.security_level)
        self.ibe = BonehFranklinIBE(self.pairing)
        self.batch_verifier = BatchVerifier(self.pairing)
        self.nizk = NIZKProof(self.pairing)
        
        # System state
        self.public_key: Optional[PublicKey] = None
        self.secret_shares: Dict[int, int] = {}  # Validator secret shares
        self.threshold_decryptor: Optional[ThresholdDecryption] = None
        
        # Performance tracking
        self.stats = {
            'setup_time': 0.0,
            'total_encryptions': 0,
            'total_verifications': 0,
            'total_decryptions': 0,
        }
    
    def setup(self) -> Tuple[PublicKey, Dict[int, int]]:
        """
        Phase 1: Setup - Run DKG to generate system parameters
        
        Returns: (public_key, secret_shares_dict)
        """
        print("\n" + "="*70)
        print("BOLT SETUP PHASE")
        print("="*70)
        
        start_time = time.time()
        
        # Run DKG
        dkg = DistributedKeyGeneration(self.config, self.pairing)
        self.public_key, self.secret_shares = dkg.run_dkg()
        
        # Initialize threshold decryption
        self.threshold_decryptor = ThresholdDecryption(
            self.pairing,
            self.config.crypto.threshold
        )
        
        setup_time = time.time() - start_time
        self.stats['setup_time'] = setup_time
        
        print(f"\n✓ Setup complete in {setup_time:.3f}s")
        print(f"  - Validators: {self.config.crypto.num_validators}")
        print(f"  - Threshold: {self.config.crypto.threshold}")
        print(f"  - Public key generated")
        
        return self.public_key, self.secret_shares
    
    def encrypt_transaction(self,
                           transaction: Transaction,
                           block_id: str,
                           with_proof: bool = True) -> EncryptedTransaction:
        """
        Phase 2: Encrypt transaction for future block
        
        Args:
            transaction: The transaction to encrypt
            block_id: Identity of target block (e.g., "block_12345")
            with_proof: Whether to generate NIZK proof
        
        Returns: Encrypted transaction
        """
        if self.public_key is None:
            raise ValueError("System not initialized. Run setup() first.")
        
        start_time = time.time()
        
        # Encrypt transaction data for block identity
        tx_bytes = transaction.to_bytes()
        ciphertext = self.ibe.encrypt(self.public_key, block_id, tx_bytes)
        
        # Optional: Generate NIZK proof of correct encryption
        proof = None
        if with_proof:
            # In real implementation, would prove knowledge of randomness
            proof = {'placeholder': 'nizk_proof'}
        
        enc_tx = EncryptedTransaction(
            tx_id=transaction.tx_id,
            ciphertext=ciphertext,
            proof=proof,
            block_id=block_id
        )
        
        self.stats['total_encryptions'] += 1
        
        return enc_tx
    
    def encrypt_batch(self,
                     transactions: List[Transaction],
                     block_id: str) -> BatchedBlock:
        """
        Encrypt a batch of transactions
        
        Args:
            transactions: List of transactions
            block_id: Target block identity
        
        Returns: Batched block of encrypted transactions
        """
        print(f"\nEncrypting batch of {len(transactions)} transactions for {block_id}...")
        
        start_time = time.time()
        
        encrypted_txs = []
        for tx in transactions:
            enc_tx = self.encrypt_transaction(tx, block_id, with_proof=False)
            encrypted_txs.append(enc_tx)
        
        batch = BatchedBlock(
            block_id=block_id,
            encrypted_txs=encrypted_txs,
            timestamp=time.time()
        )
        
        elapsed = time.time() - start_time
        
        print(f"✓ Batch encrypted in {elapsed:.3f}s")
        print(f"  - Throughput: {len(transactions)/elapsed:.1f} tx/s")
        print(f"  - Avg per tx: {elapsed/len(transactions)*1000:.2f} ms")
        print(f"  - Total size: {batch.total_size()/1024:.1f} KB")
        
        return batch
    
    def verify_batch(self,
                    batch: BatchedBlock,
                    use_optimization: bool = True) -> bool:
        """
        Phase 3: Batch verification of encrypted transactions
        
        This is BOLT's main contribution: O(log B) verification instead of O(B)
        
        Args:
            batch: Batch of encrypted transactions
            use_optimization: Use optimized O(log B) algorithm
        
        Returns: True if batch is valid
        """
        if self.public_key is None:
            raise ValueError("System not initialized")
        
        print(f"\nVerifying batch of {batch.num_transactions()} transactions...")
        
        start_time = time.time()
        
        # Extract ciphertexts and identities
        ciphertexts = [enc_tx.ciphertext for enc_tx in batch.encrypted_txs]
        identities = [enc_tx.block_id for enc_tx in batch.encrypted_txs]
        
        # Choose verification method
        if use_optimization:
            # BOLT's optimized O(log B) batch verification
            valid = self.batch_verifier.optimized_batch_verify(
                self.public_key,
                ciphertexts,
                identities
            )
            method = "Optimized O(log B)"
        else:
            # Baseline O(B) verification
            valid = self.batch_verifier.batch_verify(
                self.public_key,
                ciphertexts,
                identities
            )
            method = "Standard O(B)"
        
        elapsed = time.time() - start_time
        self.stats['total_verifications'] += 1
        
        print(f"✓ Batch verification ({method}): {'VALID' if valid else 'INVALID'}")
        print(f"  - Time: {elapsed:.3f}s")
        print(f"  - Per tx: {elapsed/batch.num_transactions()*1000:.2f} ms")
        
        return valid
    
    def threshold_decrypt(self,
                         encrypted_tx: EncryptedTransaction,
                         validator_shares: Dict[int, int]) -> Transaction:
        """
        Phase 4: Threshold decryption after block finalized
        
        Args:
            encrypted_tx: Encrypted transaction
            validator_shares: Secret shares of participating validators
        
        Returns: Decrypted transaction
        """
        if self.threshold_decryptor is None:
            raise ValueError("System not initialized")
        
        if len(validator_shares) < self.config.crypto.threshold:
            raise ValueError(
                f"Need {self.config.crypto.threshold} validators, "
                f"got {len(validator_shares)}"
            )
        
        start_time = time.time()
        
        # Step 1: Each validator performs partial decryption
        partial_decryptions = []
        for validator_id, secret_share in validator_shares.items():
            partial, vid = self.threshold_decryptor.partial_decrypt(
                secret_share,
                encrypted_tx.ciphertext.c1,
                validator_id
            )
            partial_decryptions.append((partial, vid))
        
        # Step 2: Combine partial decryptions
        combined = self.threshold_decryptor.combine_partials(
            partial_decryptions,
            self.config.crypto.threshold
        )
        
        # Step 3: Use combined result to decrypt
        # (In real implementation, this would use the combined decryption key)
        # For now, we simulate by using the first validator's share
        first_validator_share = list(validator_shares.values())[0]
        
        # Create temporary secret key for decryption
        from crypto_primitives import SecretKey
        temp_sk = SecretKey(
            identity=encrypted_tx.block_id,
            sk=combined,  # Use combined result
            params=self.public_key.params
        )
        
        # Decrypt
        decrypted_bytes = self.ibe.decrypt(temp_sk, encrypted_tx.ciphertext)
        transaction = Transaction.from_bytes(decrypted_bytes)
        
        elapsed = time.time() - start_time
        self.stats['total_decryptions'] += 1
        
        return transaction
    
    def decrypt_batch(self,
                     batch: BatchedBlock,
                     validator_shares: Dict[int, int]) -> List[Transaction]:
        """
        Decrypt all transactions in a batch
        
        Args:
            batch: Batch of encrypted transactions
            validator_shares: Secret shares of participating validators
        
        Returns: List of decrypted transactions
        """
        print(f"\nDecrypting batch of {batch.num_transactions()} transactions...")
        
        start_time = time.time()
        
        transactions = []
        for enc_tx in batch.encrypted_txs:
            try:
                tx = self.threshold_decrypt(enc_tx, validator_shares)
                transactions.append(tx)
            except Exception as e:
                print(f"✗ Failed to decrypt {enc_tx.tx_id}: {e}")
        
        elapsed = time.time() - start_time
        
        print(f"✓ Batch decrypted in {elapsed:.3f}s")
        print(f"  - Successfully decrypted: {len(transactions)}/{batch.num_transactions()}")
        print(f"  - Throughput: {len(transactions)/elapsed:.1f} tx/s")
        
        return transactions
    
    def get_stats(self) -> Dict:
        """Get protocol statistics"""
        return self.stats.copy()
    
    def reset_stats(self):
        """Reset statistics"""
        self.stats = {
            'setup_time': 0.0,
            'total_encryptions': 0,
            'total_verifications': 0,
            'total_decryptions': 0,
        }


def create_sample_transactions(num_txs: int) -> List[Transaction]:
    """Create sample transactions for testing"""
    transactions = []
    
    for i in range(num_txs):
        tx = Transaction(
            tx_id=f"tx_{i:06d}",
            sender=f"0x{'a'*40}",  # Ethereum-style address
            receiver=f"0x{'b'*40}",
            amount=0.1 * (i + 1),
            data=f"Transaction {i}".encode(),
            timestamp=time.time()
        )
        transactions.append(tx)
    
    return transactions


if __name__ == "__main__":
    print("\n" + "="*70)
    print("BOLT PROTOCOL - END-TO-END TEST")
    print("="*70)
    
    # Configuration
    config = Config(
        crypto=CryptoParams(
            num_validators=10,
            threshold=7,
            batch_size=100
        )
    )
    
    # Initialize BOLT
    bolt = BoltProtocol(config)
    
    # Phase 1: Setup
    print("\n[Phase 1: Setup]")
    pk, secret_shares = bolt.setup()
    
    # Create sample transactions
    print("\n[Preparing Test Data]")
    num_txs = 100
    transactions = create_sample_transactions(num_txs)
    print(f"Created {len(transactions)} sample transactions")
    
    # Phase 2: Encryption
    print("\n[Phase 2: Encryption]")
    block_id = "block_12345"
    batch = bolt.encrypt_batch(transactions, block_id)
    
    # Phase 3: Batch Verification
    print("\n[Phase 3: Batch Verification]")
    
    # Test both verification methods
    print("\n--- Standard O(B) Verification ---")
    valid_standard = bolt.verify_batch(batch, use_optimization=False)
    
    print("\n--- BOLT Optimized O(log B) Verification ---")
    valid_optimized = bolt.verify_batch(batch, use_optimization=True)
    
    assert valid_standard == valid_optimized, "Verification methods disagree!"
    
    # Phase 4: Threshold Decryption
    print("\n[Phase 4: Threshold Decryption]")
    
    # Use threshold number of validators
    participating_shares = dict(list(secret_shares.items())[:config.crypto.threshold])
    
    # Decrypt first transaction as test
    print("\nDecrypting first transaction...")
    decrypted_tx = bolt.threshold_decrypt(batch.encrypted_txs[0], participating_shares)
    print(f"✓ Decrypted tx_id: {decrypted_tx.tx_id}")
    print(f"  Original: {transactions[0].tx_id}")
    assert decrypted_tx.tx_id == transactions[0].tx_id, "Decryption failed!"
    
    # Statistics
    print("\n" + "="*70)
    print("PROTOCOL STATISTICS")
    print("="*70)
    stats = bolt.get_stats()
    for key, value in stats.items():
        if 'time' in key:
            print(f"{key}: {value:.3f}s")
        else:
            print(f"{key}: {value}")
    
    print("\n" + "="*70)
    print("✓ All tests passed! BOLT protocol working correctly.")
    print("="*70)
