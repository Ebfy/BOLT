#!/usr/bin/env python3
"""
BOLT Quick Test Script
Run this to verify your installation works correctly
"""

import sys

def test_imports():
    """Test that all modules can be imported"""
    print("Testing imports...")
    
    try:
        import config
        print("  ✓ config.py")
    except ImportError as e:
        print(f"  ✗ config.py: {e}")
        return False
    
    try:
        import crypto_primitives
        print("  ✓ crypto_primitives.py")
    except ImportError as e:
        print(f"  ✗ crypto_primitives.py: {e}")
        return False
    
    try:
        import dkg
        print("  ✓ dkg.py")
    except ImportError as e:
        print(f"  ✗ dkg.py: {e}")
        return False
    
    try:
        import bolt
        print("  ✓ bolt.py")
    except ImportError as e:
        print(f"  ✗ bolt.py: {e}")
        return False
    
    try:
        import experiments
        print("  ✓ experiments.py")
    except ImportError as e:
        print(f"  ✗ experiments.py: {e}")
        return False
    
    try:
        import analysis
        print("  ✓ analysis.py")
    except ImportError as e:
        print(f"  ✗ analysis.py: {e}")
        return False
    
    return True

def test_basic_functionality():
    """Test basic BOLT functionality"""
    print("\nTesting basic functionality...")
    
    try:
        from config import Config, CryptoParams
        from bolt import BoltProtocol, create_sample_transactions
        
        # Small test configuration
        config = Config(
            crypto=CryptoParams(
                num_validators=5,
                threshold=4,
                batch_size=10
            )
        )
        
        print("  ✓ Configuration created")
        
        # Initialize BOLT
        bolt = BoltProtocol(config)
        print("  ✓ BOLT protocol initialized")
        
        # Run setup
        pk, secret_shares = bolt.setup()
        print("  ✓ DKG setup complete")
        
        # Create and encrypt transactions
        transactions = create_sample_transactions(10)
        batch = bolt.encrypt_batch(transactions, "test_block")
        print("  ✓ Batch encryption complete")
        
        # Verify batch
        valid = bolt.verify_batch(batch, use_optimization=True)
        print(f"  ✓ Batch verification: {'VALID' if valid else 'INVALID'}")
        
        # Decrypt one transaction
        participating_shares = dict(list(secret_shares.items())[:config.crypto.threshold])
        decrypted = bolt.threshold_decrypt(batch.encrypted_txs[0], participating_shares)
        print(f"  ✓ Threshold decryption complete")
        
        # Verify correctness
        assert decrypted.tx_id == transactions[0].tx_id
        print("  ✓ Decryption correctness verified")
        
        return True
        
    except Exception as e:
        print(f"  ✗ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    print("="*70)
    print("BOLT INSTALLATION TEST")
    print("="*70)
    
    # Test imports
    if not test_imports():
        print("\n❌ Import test failed!")
        print("Make sure all 6 .py files are in the same directory.")
        sys.exit(1)
    
    print("\n✅ All imports successful!")
    
    # Test functionality
    if not test_basic_functionality():
        print("\n❌ Functionality test failed!")
        sys.exit(1)
    
    print("\n"+"="*70)
    print("✅ ALL TESTS PASSED!")
    print("="*70)
    print("\nYou're ready to run experiments!")
    print("\nNext steps:")
    print("  1. Quick test: python bolt.py")
    print("  2. Small experiment: python experiments.py")
    print("  3. Full experiment: python run_medium.py")
    print("="*70)

if __name__ == "__main__":
    main()
