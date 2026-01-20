# BOLT Setup Instructions

## Quick Start (5 minutes)

### Step 1: Download Files

Download all these files to the same directory:

**Core Implementation (Required):**
1. `config.py` - Configuration system
2. `crypto_primitives.py` - Cryptographic primitives
3. `dkg.py` - Distributed key generation
4. `bolt.py` - Main BOLT protocol
5. `experiments.py` - Experimental framework
6. `analysis.py` - Results analysis

**Helper Files (Recommended):**
7. `test_installation.py` - Installation tester
8. `run_medium.py` - Medium-scale experiments
9. `requirements.txt` - Dependencies (none required!)
10. `README.md` - Complete documentation

### Step 2: Verify Python Version

```bash
python3 --version
# Should be Python 3.8 or higher
```

### Step 3: Test Installation

```bash
python3 test_installation.py
```

Expected output:
```
======================================================================
BOLT INSTALLATION TEST
======================================================================
Testing imports...
  ✓ config.py
  ✓ crypto_primitives.py
  ✓ dkg.py
  ✓ bolt.py
  ✓ experiments.py
  ✓ analysis.py

✅ All imports successful!

Testing basic functionality...
  ✓ Configuration created
  ✓ BOLT protocol initialized
  ✓ DKG setup complete
  ✓ Batch encryption complete
  ✓ Batch verification: VALID
  ✓ Threshold decryption complete
  ✓ Decryption correctness verified

======================================================================
✅ ALL TESTS PASSED!
======================================================================
```

### Step 4: Run Your First Experiment

**Option A: Quick Test (30 seconds)**
```bash
python3 bolt.py
```

**Option B: Small Experiment (2-3 minutes)**
```bash
python3 experiments.py
```

**Option C: Medium-Scale Experiments (3-5 minutes)**
```bash
python3 run_medium.py
```

## Troubleshooting

### "ModuleNotFoundError: No module named 'X'"

**Solution**: Make sure all 6 core .py files are in the same directory.

```bash
ls *.py
# Should show: config.py, crypto_primitives.py, dkg.py, bolt.py, experiments.py, analysis.py
```

### "ImportError: cannot import name 'X'"

**Solution**: You might have an old version of one file. Download all files again.

### Experiments are slow

**Normal**: Medium-scale experiments take 3-5 minutes on most machines.
- 10 validators: Fast (~seconds)
- 100 validators: Medium (~1-2 minutes per experiment)
- 1000 validators: Slow (simulated pairing operations)

## File Descriptions

### Core Implementation

**config.py** (265 lines)
- Configuration classes
- Three presets: default, testing, paper
- No dependencies

**crypto_primitives.py** (487 lines)
- Boneh-Franklin IBE
- Batch verification (O(log B))
- Simplified pairing operations
- No dependencies

**dkg.py** (498 lines)
- Shamir secret sharing
- Distributed key generation
- Threshold decryption
- No dependencies

**bolt.py** (479 lines)
- Main BOLT protocol
- Transaction encryption/decryption
- Batch processing
- Performance tracking
- No dependencies

**experiments.py** (477 lines)
- Experimental framework
- Baseline implementations
- Result collection
- Exports to JSON/CSV
- No dependencies

**analysis.py** (477 lines)
- Load experimental results
- Generate tables and figures
- LaTeX table generation
- CSV data export
- No dependencies

## System Requirements

### Minimum
- Python 3.8+
- 2 GB RAM
- 100 MB disk space

### Recommended (for paper experiments)
- Python 3.10+
- 8 GB RAM
- 1 GB disk space
- Multi-core CPU

## Operating Systems

✅ **Linux** (Tested)
✅ **macOS** (Should work)
✅ **Windows** (Should work with Python 3)

## Dependencies

**None required!** 🎉

This implementation uses only Python standard library.

**Optional** (for visualization):
```bash
pip install matplotlib  # For generating figures
```

But you can also generate figures from the CSV files using Excel, Google Sheets, or any plotting tool.

## Verification

After installation, run:

```bash
# Test 1: Check imports
python3 -c "import config, crypto_primitives, dkg, bolt, experiments, analysis; print('✓ All imports work')"

# Test 2: Quick functionality test
python3 test_installation.py

# Test 3: Run BOLT core
python3 bolt.py
```

All three should complete without errors.

## Next Steps

Once installation is verified:

1. **Review code**: Start with `bolt.py` to understand the protocol
2. **Run experiments**: Use `run_medium.py` for comprehensive results
3. **Analyze results**: Use `analysis.py` to generate paper artifacts
4. **Write paper**: Use generated tables and figures

## Support

If you encounter issues:

1. Check Python version: `python3 --version` (need 3.8+)
2. Verify all files are present: `ls *.py | wc -l` (should be 6+)
3. Run installation test: `python3 test_installation.py`
4. Check for typos in filenames

## Quick Reference

```bash
# Installation test
python3 test_installation.py

# Quick functionality test (30 sec)
python3 bolt.py

# Small experiment (2-3 min)
python3 experiments.py

# Medium experiment (3-5 min)
python3 run_medium.py

# Generate paper artifacts
python3 analysis.py --input results/bolt_medium_results.json --output paper_artifacts/
```

That's it! You're ready to run BOLT experiments on your machine. 🚀
