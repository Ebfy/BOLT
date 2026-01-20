"""
BOLT: Batched Optimized Threshold Encryption for Blockchain Mempool Privacy
Configuration File

Target: USENIX Security '26 Submission
Author: Research Implementation
"""

from dataclasses import dataclass
from typing import Dict, List
import json


@dataclass
class CryptoParams:
    """Cryptographic parameters for BOLT"""
    # Security parameter (bits)
    security_level: int = 128
    
    # Pairing curve parameters (BLS12-381 equivalent)
    curve_name: str = "BLS12-381"
    prime_bits: int = 381
    
    # Threshold parameters
    threshold: int = 67  # t = 2/3 * n (Byzantine fault tolerance)
    num_validators: int = 100  # Total number of validators
    
    # Batch verification parameters
    batch_size: int = 1000  # Number of transactions per batch
    
    def __post_init__(self):
        assert self.threshold <= self.num_validators, "Threshold cannot exceed total validators"
        assert self.threshold > self.num_validators // 2, "Need honest majority"


@dataclass
class SystemParams:
    """System-level parameters for BOLT"""
    # Transaction parameters
    tx_size: int = 250  # Average transaction size (bytes)
    gas_limit: int = 30_000_000  # Block gas limit (Ethereum-like)
    
    # Network parameters
    bandwidth_mbps: int = 100  # Network bandwidth (Mbps)
    latency_ms: int = 50  # Network latency (ms)
    
    # Blockchain parameters
    block_time: int = 12  # Block time in seconds (Ethereum)
    mempool_size: int = 50000  # Max transactions in mempool


@dataclass
class ExperimentConfig:
    """Experimental configuration"""
    # Batch sizes to test
    batch_sizes: List[int] = None
    
    # Number of validators to test
    validator_counts: List[int] = None
    
    # Number of trials per configuration
    num_trials: int = 10
    
    # Output directory for results
    results_dir: str = "results"
    
    # Comparison baselines
    baselines: List[str] = None
    
    def __post_init__(self):
        if self.batch_sizes is None:
            self.batch_sizes = [100, 500, 1000, 5000, 10000]
        
        if self.validator_counts is None:
            self.validator_counts = [10, 50, 100, 500, 1000]
        
        if self.baselines is None:
            self.baselines = ["ferveo", "choudhuri", "naive"]


@dataclass
class BenchmarkMetrics:
    """Metrics to measure in experiments"""
    # Time metrics (ms)
    setup_time: bool = True
    encryption_time: bool = True
    decryption_time: bool = True
    batch_verification_time: bool = True
    
    # Communication metrics (bytes)
    ciphertext_size: bool = True
    proof_size: bool = True
    total_communication: bool = True
    
    # Computational metrics
    pairing_operations: bool = True
    exponentiation_operations: bool = True
    
    # Gas cost metrics (for Ethereum deployment)
    setup_gas: bool = True
    verification_gas: bool = True


class Config:
    """Main configuration class for BOLT"""
    
    def __init__(
        self,
        crypto: CryptoParams = None,
        system: SystemParams = None,
        experiment: ExperimentConfig = None,
        metrics: BenchmarkMetrics = None
    ):
        self.crypto = crypto or CryptoParams()
        self.system = system or SystemParams()
        self.experiment = experiment or ExperimentConfig()
        self.metrics = metrics or BenchmarkMetrics()
    
    def to_dict(self) -> Dict:
        """Convert configuration to dictionary"""
        return {
            "crypto": self.crypto.__dict__,
            "system": self.system.__dict__,
            "experiment": {
                k: v for k, v in self.experiment.__dict__.items()
                if not k.startswith('_')
            },
            "metrics": self.metrics.__dict__
        }
    
    def save(self, filepath: str):
        """Save configuration to JSON file"""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
    
    @classmethod
    def load(cls, filepath: str) -> 'Config':
        """Load configuration from JSON file"""
        with open(filepath, 'r') as f:
            data = json.load(f)
        
        return cls(
            crypto=CryptoParams(**data['crypto']),
            system=SystemParams(**data['system']),
            experiment=ExperimentConfig(**data['experiment']),
            metrics=BenchmarkMetrics(**data['metrics'])
        )
    
    def get_comparison_targets(self) -> Dict[str, Dict]:
        """Get performance targets for comparison with baselines
        
        Based on published results:
        - Ferveo (2022): Baseline from ePrint
        - Choudhuri et al. (2024): USENIX Security competitor
        """
        return {
            "ferveo": {
                "setup_time_ms": 5000,  # Estimated from paper
                "encryption_time_ms": 10,
                "decryption_time_ms": 15,
                "batch_verification_time_ms": 500,
                "communication_kb": 50,
                "complexity": "O(n)",  # Linear in number of validators
            },
            "choudhuri": {
                "setup_time_ms": 3000,  # From USENIX Sec 2024 paper
                "encryption_time_ms": 8,
                "decryption_time_ms": 12,
                "batch_verification_time_ms": 300,
                "communication_kb": 40,
                "complexity": "O(n)",
            },
            "bolt": {
                "setup_time_ms": 4000,  # Target
                "encryption_time_ms": 5,  # Target (2x improvement)
                "decryption_time_ms": 8,  # Target (1.5x improvement)
                "batch_verification_time_ms": 100,  # Target (O(log B))
                "communication_kb": 30,  # Target (30% reduction)
                "complexity": "O(log B)",  # Logarithmic in batch size
            }
        }


# Default configuration for quick access
DEFAULT_CONFIG = Config()

# Small-scale testing configuration (for development)
TESTING_CONFIG = Config(
    crypto=CryptoParams(
        security_level=128,
        threshold=7,
        num_validators=10,
        batch_size=100
    ),
    system=SystemParams(
        tx_size=250,
        gas_limit=30_000_000,
        bandwidth_mbps=100,
        latency_ms=50
    ),
    experiment=ExperimentConfig(
        batch_sizes=[10, 50, 100],
        validator_counts=[10, 20, 30],
        num_trials=3,
        results_dir="test_results"
    )
)

# Large-scale experiment configuration (for paper results)
PAPER_CONFIG = Config(
    crypto=CryptoParams(
        security_level=128,
        threshold=67,
        num_validators=100,
        batch_size=5000
    ),
    system=SystemParams(
        tx_size=250,
        gas_limit=30_000_000,
        bandwidth_mbps=100,
        latency_ms=50
    ),
    experiment=ExperimentConfig(
        batch_sizes=[100, 500, 1000, 2500, 5000, 10000],
        validator_counts=[10, 50, 100, 250, 500, 1000],
        num_trials=10,
        results_dir="paper_results",
        baselines=["ferveo", "choudhuri", "naive"]
    )
)


def get_config(config_name: str = "default") -> Config:
    """Get a predefined configuration
    
    Args:
        config_name: One of 'default', 'testing', 'paper'
    
    Returns:
        Config object
    """
    configs = {
        "default": DEFAULT_CONFIG,
        "testing": TESTING_CONFIG,
        "paper": PAPER_CONFIG
    }
    
    if config_name not in configs:
        raise ValueError(f"Unknown config: {config_name}. Choose from {list(configs.keys())}")
    
    return configs[config_name]


if __name__ == "__main__":
    # Example: Save default configuration
    config = get_config("paper")
    config.save("bolt_config.json")
    print("Configuration saved to bolt_config.json")
    
    # Print comparison targets
    print("\nPerformance Comparison Targets:")
    for system, metrics in config.get_comparison_targets().items():
        print(f"\n{system.upper()}:")
        for metric, value in metrics.items():
            print(f"  {metric}: {value}")
