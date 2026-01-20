"""
BOLT: Results Analysis and Visualization
Generate figures and tables for USENIX Security '26 paper

Usage:
    python analysis.py --input results/bolt_paper_results.json --output figures/
"""

import json
import os
from typing import List, Dict, Tuple
from dataclasses import dataclass
import csv
import argparse


@dataclass
class ComparisonMetric:
    """Metric for comparing systems"""
    metric_name: str
    bolt_value: float
    ferveo_value: float
    naive_value: float
    unit: str
    
    def speedup_vs_ferveo(self) -> float:
        """Calculate speedup relative to Ferveo"""
        if self.ferveo_value == 0:
            return 0
        return self.ferveo_value / self.bolt_value
    
    def speedup_vs_naive(self) -> float:
        """Calculate speedup relative to naive"""
        if self.naive_value == 0:
            return 0
        return self.naive_value / self.bolt_value


class ResultsAnalyzer:
    """Analyze experimental results for paper"""
    
    def __init__(self, results_file: str):
        self.results_file = results_file
        self.results = []
        self.load_results()
    
    def load_results(self):
        """Load results from JSON file"""
        with open(self.results_file, 'r') as f:
            data = json.load(f)
        
        self.results = data
        print(f"✓ Loaded {len(self.results)} experiment results")
    
    def filter_results(
        self,
        system: str = None,
        batch_size: int = None,
        num_validators: int = None
    ) -> List[Dict]:
        """Filter results by criteria"""
        filtered = self.results
        
        if system:
            filtered = [r for r in filtered if r['system'] == system]
        
        if batch_size:
            filtered = [r for r in filtered if r['batch_size'] == batch_size]
        
        if num_validators:
            filtered = [r for r in filtered if r['num_validators'] == num_validators]
        
        return filtered
    
    def get_average_metric(
        self,
        results: List[Dict],
        metric_name: str
    ) -> float:
        """Get average value of a metric"""
        values = [r[metric_name] for r in results if metric_name in r]
        if not values:
            return 0.0
        return sum(values) / len(values)
    
    def generate_comparison_table(self) -> List[ComparisonMetric]:
        """Generate comparison table (Table 1 in paper)
        
        Compares BOLT vs Ferveo vs Naive for key metrics
        """
        print("\n" + "="*70)
        print("Table 1: Performance Comparison (n=100, t=67, B=1000)")
        print("="*70)
        
        # Fixed configuration for comparison
        n = 100
        t = 67
        B = 1000
        
        # Get results for each system
        bolt_results = self.filter_results(system='bolt', num_validators=n, batch_size=B)
        ferveo_results = self.filter_results(system='ferveo', num_validators=n, batch_size=B)
        naive_results = self.filter_results(system='naive', num_validators=n, batch_size=B)
        
        # Metrics to compare
        metrics = [
            ('setup_time_ms', 'Setup Time', 'ms'),
            ('encryption_time_ms', 'Encryption Time (per tx)', 'ms'),
            ('verification_time_ms', 'Batch Verification Time', 'ms'),
            ('decryption_time_ms', 'Decryption Time (per tx)', 'ms'),
            ('total_communication_bytes', 'Communication Cost', 'KB'),
            ('pairing_ops', 'Pairing Operations', 'count'),
        ]
        
        comparisons = []
        
        for metric_key, metric_label, unit in metrics:
            bolt_val = self.get_average_metric(bolt_results, metric_key)
            ferveo_val = self.get_average_metric(ferveo_results, metric_key)
            naive_val = self.get_average_metric(naive_results, metric_key)
            
            # Convert bytes to KB if needed
            if unit == 'KB' and metric_key.endswith('_bytes'):
                bolt_val /= 1024
                ferveo_val /= 1024
                naive_val /= 1024
            
            comp = ComparisonMetric(
                metric_name=metric_label,
                bolt_value=bolt_val,
                ferveo_value=ferveo_val,
                naive_value=naive_val,
                unit=unit
            )
            comparisons.append(comp)
            
            # Print table row
            speedup_f = comp.speedup_vs_ferveo()
            speedup_n = comp.speedup_vs_naive()
            
            print(f"\n{metric_label}:")
            print(f"  BOLT:    {bolt_val:>10.2f} {unit}")
            print(f"  Ferveo:  {ferveo_val:>10.2f} {unit} ({speedup_f:.2f}x)")
            print(f"  Naive:   {naive_val:>10.2f} {unit} ({speedup_n:.2f}x)")
        
        return comparisons
    
    def generate_scalability_data(self) -> Dict:
        """Generate scalability data (Figure 3 in paper)
        
        Shows how verification time scales with batch size
        """
        print("\n" + "="*70)
        print("Figure 3: Scalability - Batch Verification Time vs Batch Size")
        print("="*70)
        
        # Fixed validators
        n = 100
        
        # Get all unique batch sizes
        batch_sizes = sorted(set(r['batch_size'] for r in self.results))
        
        scalability = {
            'batch_sizes': batch_sizes,
            'bolt': [],
            'ferveo': [],
            'naive': []
        }
        
        for B in batch_sizes:
            for system in ['bolt', 'ferveo', 'naive']:
                results = self.filter_results(
                    system=system,
                    num_validators=n,
                    batch_size=B
                )
                avg_time = self.get_average_metric(results, 'verification_time_ms')
                scalability[system].append(avg_time)
        
        # Print data
        print("\nBatch Size | BOLT (ms) | Ferveo (ms) | Naive (ms)")
        print("-" * 60)
        for i, B in enumerate(batch_sizes):
            print(f"{B:>10} | {scalability['bolt'][i]:>9.2f} | "
                  f"{scalability['ferveo'][i]:>11.2f} | {scalability['naive'][i]:>9.2f}")
        
        return scalability
    
    def generate_validator_scaling_data(self) -> Dict:
        """Generate validator scaling data (Figure 4 in paper)
        
        Shows how setup time scales with number of validators
        """
        print("\n" + "="*70)
        print("Figure 4: Setup Time vs Number of Validators")
        print("="*70)
        
        # Fixed batch size
        B = 1000
        
        # Get all unique validator counts
        validator_counts = sorted(set(r['num_validators'] for r in self.results))
        
        scaling = {
            'validator_counts': validator_counts,
            'bolt': [],
            'ferveo': [],
            'naive': []
        }
        
        for n in validator_counts:
            for system in ['bolt', 'ferveo', 'naive']:
                results = self.filter_results(
                    system=system,
                    num_validators=n,
                    batch_size=B
                )
                avg_time = self.get_average_metric(results, 'setup_time_ms')
                scaling[system].append(avg_time)
        
        # Print data
        print("\nValidators | BOLT (ms) | Ferveo (ms) | Naive (ms)")
        print("-" * 60)
        for i, n in enumerate(validator_counts):
            print(f"{n:>10} | {scaling['bolt'][i]:>9.2f} | "
                  f"{scaling['ferveo'][i]:>11.2f} | {scaling['naive'][i]:>9.2f}")
        
        return scaling
    
    def generate_throughput_data(self) -> Dict:
        """Generate throughput comparison (Figure 5 in paper)"""
        print("\n" + "="*70)
        print("Figure 5: Throughput Comparison")
        print("="*70)
        
        n = 100
        B = 1000
        
        throughput = {}
        
        for system in ['bolt', 'ferveo', 'naive']:
            results = self.filter_results(
                system=system,
                num_validators=n,
                batch_size=B
            )
            
            throughput[system] = {
                'encryption': self.get_average_metric(results, 'encryption_throughput'),
                'verification': self.get_average_metric(results, 'verification_throughput'),
                'decryption': self.get_average_metric(results, 'decryption_throughput'),
            }
        
        # Print comparison
        print("\n             | BOLT (tx/s) | Ferveo (tx/s) | Naive (tx/s)")
        print("-" * 70)
        for phase in ['encryption', 'verification', 'decryption']:
            print(f"{phase:>12} | {throughput['bolt'][phase]:>11.1f} | "
                  f"{throughput['ferveo'][phase]:>13.1f} | {throughput['naive'][phase]:>11.1f}")
        
        return throughput
    
    def generate_complexity_analysis(self) -> Dict:
        """Generate computational complexity comparison"""
        print("\n" + "="*70)
        print("Table 2: Computational Complexity")
        print("="*70)
        
        # Theoretical complexity
        complexity = {
            'BOLT': {
                'verification': 'O(log B)',
                'setup': 'O(n²)',
                'encryption': 'O(1)',
                'decryption': 'O(t)',
            },
            'Ferveo': {
                'verification': 'O(B)',
                'setup': 'O(n²)',
                'encryption': 'O(1)',
                'decryption': 'O(t)',
            },
            'Naive': {
                'verification': 'O(B)',
                'setup': 'O(n²)',
                'encryption': 'O(1)',
                'decryption': 'O(t)',
            }
        }
        
        # Print table
        print("\n           | Verification | Setup  | Encryption | Decryption")
        print("-" * 70)
        for system, comp in complexity.items():
            print(f"{system:>10} | {comp['verification']:>12} | {comp['setup']:>6} | "
                  f"{comp['encryption']:>10} | {comp['decryption']:>10}")
        
        return complexity
    
    def save_latex_table(self, output_dir: str):
        """Save comparison table in LaTeX format"""
        os.makedirs(output_dir, exist_ok=True)
        
        comparisons = self.generate_comparison_table()
        
        latex_file = os.path.join(output_dir, "comparison_table.tex")
        
        with open(latex_file, 'w') as f:
            f.write("\\begin{table}[t]\n")
            f.write("\\centering\n")
            f.write("\\caption{Performance Comparison: BOLT vs Baselines}\n")
            f.write("\\label{tab:comparison}\n")
            f.write("\\begin{tabular}{lrrr}\n")
            f.write("\\toprule\n")
            f.write("Metric & BOLT & Ferveo & Naive \\\\\n")
            f.write("\\midrule\n")
            
            for comp in comparisons:
                f.write(f"{comp.metric_name} & "
                       f"{comp.bolt_value:.2f} & "
                       f"{comp.ferveo_value:.2f} & "
                       f"{comp.naive_value:.2f} \\\\\n")
            
            f.write("\\bottomrule\n")
            f.write("\\end{tabular}\n")
            f.write("\\end{table}\n")
        
        print(f"\n✓ LaTeX table saved to {latex_file}")
    
    def save_csv_data(self, output_dir: str):
        """Save all figure data as CSV files"""
        os.makedirs(output_dir, exist_ok=True)
        
        # Figure 3: Scalability
        scalability = self.generate_scalability_data()
        csv_file = os.path.join(output_dir, "figure3_scalability.csv")
        with open(csv_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Batch Size', 'BOLT (ms)', 'Ferveo (ms)', 'Naive (ms)'])
            for i, B in enumerate(scalability['batch_sizes']):
                writer.writerow([
                    B,
                    scalability['bolt'][i],
                    scalability['ferveo'][i],
                    scalability['naive'][i]
                ])
        print(f"✓ Scalability data saved to {csv_file}")
        
        # Figure 4: Validator scaling
        validator_scaling = self.generate_validator_scaling_data()
        csv_file = os.path.join(output_dir, "figure4_validator_scaling.csv")
        with open(csv_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Validators', 'BOLT (ms)', 'Ferveo (ms)', 'Naive (ms)'])
            for i, n in enumerate(validator_scaling['validator_counts']):
                writer.writerow([
                    n,
                    validator_scaling['bolt'][i],
                    validator_scaling['ferveo'][i],
                    validator_scaling['naive'][i]
                ])
        print(f"✓ Validator scaling data saved to {csv_file}")
        
        # Figure 5: Throughput
        throughput = self.generate_throughput_data()
        csv_file = os.path.join(output_dir, "figure5_throughput.csv")
        with open(csv_file, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Phase', 'BOLT (tx/s)', 'Ferveo (tx/s)', 'Naive (tx/s)'])
            for phase in ['encryption', 'verification', 'decryption']:
                writer.writerow([
                    phase.capitalize(),
                    throughput['bolt'][phase],
                    throughput['ferveo'][phase],
                    throughput['naive'][phase]
                ])
        print(f"✓ Throughput data saved to {csv_file}")
    
    def generate_paper_statistics(self) -> Dict:
        """Generate key statistics to cite in paper"""
        print("\n" + "="*70)
        print("KEY STATISTICS FOR PAPER")
        print("="*70)
        
        # Get baseline configuration results
        n, t, B = 100, 67, 1000
        
        bolt = self.filter_results(system='bolt', num_validators=n, batch_size=B)
        ferveo = self.filter_results(system='ferveo', num_validators=n, batch_size=B)
        
        stats = {}
        
        # Verification speedup
        bolt_ver = self.get_average_metric(bolt, 'verification_time_ms')
        ferveo_ver = self.get_average_metric(ferveo, 'verification_time_ms')
        speedup_ver = ferveo_ver / bolt_ver if bolt_ver > 0 else 0
        
        stats['verification_speedup'] = speedup_ver
        print(f"\n✓ Verification Speedup: {speedup_ver:.2f}x faster than Ferveo")
        
        # Throughput improvement
        bolt_thr = self.get_average_metric(bolt, 'verification_throughput')
        ferveo_thr = self.get_average_metric(ferveo, 'verification_throughput')
        
        stats['throughput_improvement'] = bolt_thr / ferveo_thr if ferveo_thr > 0 else 0
        print(f"✓ Throughput: {bolt_thr:.1f} tx/s vs Ferveo's {ferveo_thr:.1f} tx/s")
        
        # Communication reduction
        bolt_comm = self.get_average_metric(bolt, 'total_communication_bytes')
        ferveo_comm = self.get_average_metric(ferveo, 'total_communication_bytes')
        comm_reduction = (1 - bolt_comm / ferveo_comm) * 100 if ferveo_comm > 0 else 0
        
        stats['communication_reduction_pct'] = comm_reduction
        print(f"✓ Communication: {comm_reduction:.1f}% reduction vs Ferveo")
        
        # Operation count reduction
        bolt_ops = self.get_average_metric(bolt, 'pairing_ops')
        ferveo_ops = self.get_average_metric(ferveo, 'pairing_ops')
        ops_reduction = (1 - bolt_ops / ferveo_ops) * 100 if ferveo_ops > 0 else 0
        
        stats['pairing_ops_reduction_pct'] = ops_reduction
        print(f"✓ Pairing Operations: {ops_reduction:.1f}% reduction")
        
        return stats
    
    def generate_all_paper_artifacts(self, output_dir: str = "paper_artifacts"):
        """Generate all tables, figures, and statistics for paper"""
        print("\n" + "="*70)
        print("GENERATING ALL PAPER ARTIFACTS")
        print("="*70)
        
        os.makedirs(output_dir, exist_ok=True)
        
        # Table 1: Comparison
        self.generate_comparison_table()
        
        # Table 2: Complexity
        self.generate_complexity_analysis()
        
        # Figures (as CSV data)
        self.save_csv_data(output_dir)
        
        # LaTeX tables
        self.save_latex_table(output_dir)
        
        # Key statistics
        stats = self.generate_paper_statistics()
        
        # Save statistics to JSON
        stats_file = os.path.join(output_dir, "key_statistics.json")
        with open(stats_file, 'w') as f:
            json.dump(stats, f, indent=2)
        print(f"\n✓ Key statistics saved to {stats_file}")
        
        print("\n" + "="*70)
        print(f"✓ All paper artifacts saved to {output_dir}/")
        print("="*70)


def main():
    parser = argparse.ArgumentParser(description='Analyze BOLT experiment results')
    parser.add_argument('--input', type=str, default='results/bolt_paper_results.json',
                       help='Input results JSON file')
    parser.add_argument('--output', type=str, default='paper_artifacts',
                       help='Output directory for paper artifacts')
    
    args = parser.parse_args()
    
    # Load and analyze results
    analyzer = ResultsAnalyzer(args.input)
    
    # Generate all paper artifacts
    analyzer.generate_all_paper_artifacts(args.output)


if __name__ == "__main__":
    main()
