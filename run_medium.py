#!/usr/bin/env python3
"""Run BOLT medium-scale experiments (faster than full paper)"""

import sys
import os
os.chdir('/mnt/user-data/outputs')
sys.path.insert(0, '/mnt/user-data/outputs')

from experiments import ExperimentRunner
from config import Config, CryptoParams, ExperimentConfig

# Medium-scale configuration
config = Config(
    crypto=CryptoParams(
        num_validators=100,
        threshold=67,
        batch_size=1000
    ),
    experiment=ExperimentConfig(
        batch_sizes=[100, 500, 1000, 5000],  # 4 sizes instead of 6
        validator_counts=[10, 50, 100],       # 3 counts instead of 6
        num_trials=3,                          # 3 trials instead of 10
        results_dir="results",
        baselines=["ferveo", "naive"]          # 2 baselines instead of 3
    )
)

print("\n" + "="*70)
print("BOLT MEDIUM-SCALE EXPERIMENTS")
print("="*70)
print("Configuration:")
print(f"  - Batch sizes: {config.experiment.batch_sizes}")
print(f"  - Validator counts: {config.experiment.validator_counts}")
print(f"  - Trials per config: {config.experiment.num_trials}")
print(f"  - Baselines: {config.experiment.baselines}")
print(f"  - Estimated time: 3-5 minutes")
print("="*70)

runner = ExperimentRunner(config)
results = runner.run_full_comparison()

# Save results
runner.save_results("bolt_medium_results.json")
runner.save_results_csv("bolt_medium_results.csv")
runner.print_summary()

print("\n" + "="*70)
print(f"✓ COMPLETE: {len(results)} experiments")
print(f"✓ Results saved to results/")
print("="*70)
