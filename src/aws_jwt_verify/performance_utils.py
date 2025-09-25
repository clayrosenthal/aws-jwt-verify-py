"""
Performance Utilities

This module provides convenient utilities and helper functions for performance
monitoring, optimization, and benchmarking of JWT verification operations.
"""

import time
import threading
from typing import Dict, Any, List, Optional, Callable
from contextlib import contextmanager

from .performance import (
    get_global_performance_monitor, get_global_shared_cache_manager,
    get_global_concurrent_handler, PerformanceMonitor, SharedCacheManager
)
from .jwks_cache import SimpleJwksCache


def enable_performance_monitoring() -> PerformanceMonitor:
    """
    Enable global performance monitoring and return the monitor instance.
    
    Returns:
        Global performance monitor instance
    """
    return get_global_performance_monitor()


def get_performance_summary() -> Dict[str, Any]:
    """
    Get a comprehensive performance summary from the global monitor.
    
    Returns:
        Dictionary containing performance metrics and statistics
    """
    monitor = get_global_performance_monitor()
    return monitor.get_performance_summary()


def reset_performance_stats() -> None:
    """Reset all global performance statistics."""
    monitor = get_global_performance_monitor()
    monitor.reset_stats()


def get_cache_sharing_stats() -> Dict[str, Any]:
    """
    Get statistics about cache sharing between verifiers.
    
    Returns:
        Dictionary containing cache sharing statistics
    """
    manager = get_global_shared_cache_manager()
    return manager.get_cache_usage_stats()


def get_concurrency_stats() -> Dict[str, Any]:
    """
    Get statistics about concurrent operations.
    
    Returns:
        Dictionary containing concurrency statistics
    """
    handler = get_global_concurrent_handler()
    return handler.get_concurrency_stats()


@contextmanager
def measure_jwt_operation(operation_name: str):
    """
    Context manager for measuring JWT operation performance.
    
    Args:
        operation_name: Name of the operation being measured
        
    Example:
        with measure_jwt_operation("custom_verification"):
            result = verify_custom_jwt(token)
    """
    monitor = get_global_performance_monitor()
    with monitor.measure_operation(operation_name):
        yield


def create_optimized_cache(cache_ttl: int = 3600, 
                          enable_monitoring: bool = True,
                          share_cache: bool = True) -> SimpleJwksCache:
    """
    Create an optimized JWKS cache with performance features enabled.
    
    Args:
        cache_ttl: Cache TTL in seconds
        enable_monitoring: Enable performance monitoring
        share_cache: Use shared cache manager for efficiency
        
    Returns:
        Optimized JWKS cache instance
    """
    if share_cache:
        manager = get_global_shared_cache_manager()
        cache_config = {
            'cache_ttl': cache_ttl,
            'enable_performance_monitoring': enable_monitoring
        }
        return manager.get_shared_cache(cache_config, SimpleJwksCache)
    else:
        return SimpleJwksCache(
            cache_ttl=cache_ttl,
            enable_performance_monitoring=enable_monitoring
        )


class PerformanceBenchmark:
    """
    Utility class for running performance benchmarks on JWT operations.
    """
    
    def __init__(self, warmup_iterations: int = 10):
        """
        Initialize performance benchmark.
        
        Args:
            warmup_iterations: Number of warmup iterations before measurement
        """
        self.warmup_iterations = warmup_iterations
        self.results: List[Dict[str, Any]] = []
    
    def benchmark_function(self, 
                          func: Callable, 
                          iterations: int = 1000,
                          name: str = "benchmark") -> Dict[str, Any]:
        """
        Benchmark a function's performance.
        
        Args:
            func: Function to benchmark
            iterations: Number of iterations to run
            name: Name of the benchmark
            
        Returns:
            Dictionary containing benchmark results
        """
        # Warmup
        for _ in range(self.warmup_iterations):
            try:
                func()
            except:
                pass  # Ignore errors during warmup
        
        # Actual benchmark
        times = []
        successful_runs = 0
        
        for _ in range(iterations):
            start_time = time.perf_counter()
            try:
                func()
                successful_runs += 1
            except:
                pass  # Count failed runs but continue
            end_time = time.perf_counter()
            times.append((end_time - start_time) * 1000)  # Convert to ms
        
        # Calculate statistics
        if times:
            avg_time = sum(times) / len(times)
            min_time = min(times)
            max_time = max(times)
            success_rate = (successful_runs / iterations) * 100
        else:
            avg_time = min_time = max_time = 0
            success_rate = 0
        
        result = {
            'name': name,
            'iterations': iterations,
            'successful_runs': successful_runs,
            'success_rate_percent': success_rate,
            'average_time_ms': avg_time,
            'min_time_ms': min_time,
            'max_time_ms': max_time,
            'total_time_ms': sum(times)
        }
        
        self.results.append(result)
        return result
    
    def benchmark_concurrent_function(self,
                                    func: Callable,
                                    num_threads: int = 10,
                                    iterations_per_thread: int = 100,
                                    name: str = "concurrent_benchmark") -> Dict[str, Any]:
        """
        Benchmark a function's performance under concurrent load.
        
        Args:
            func: Function to benchmark
            num_threads: Number of concurrent threads
            iterations_per_thread: Iterations per thread
            name: Name of the benchmark
            
        Returns:
            Dictionary containing concurrent benchmark results
        """
        from concurrent.futures import ThreadPoolExecutor, as_completed
        
        total_iterations = num_threads * iterations_per_thread
        successful_runs = 0
        
        start_time = time.perf_counter()
        
        with ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = []
            
            # Submit all tasks
            for _ in range(total_iterations):
                future = executor.submit(func)
                futures.append(future)
            
            # Wait for completion and count successes
            for future in as_completed(futures):
                try:
                    future.result()
                    successful_runs += 1
                except:
                    pass  # Count failed runs
        
        end_time = time.perf_counter()
        total_time = end_time - start_time
        
        result = {
            'name': name,
            'num_threads': num_threads,
            'iterations_per_thread': iterations_per_thread,
            'total_iterations': total_iterations,
            'successful_runs': successful_runs,
            'success_rate_percent': (successful_runs / total_iterations) * 100,
            'total_time_seconds': total_time,
            'requests_per_second': total_iterations / total_time if total_time > 0 else 0,
            'average_time_ms': (total_time / total_iterations) * 1000 if total_iterations > 0 else 0
        }
        
        self.results.append(result)
        return result
    
    def get_results(self) -> List[Dict[str, Any]]:
        """Get all benchmark results."""
        return self.results.copy()
    
    def print_results(self) -> None:
        """Print formatted benchmark results."""
        if not self.results:
            print("No benchmark results available.")
            return
        
        print("\n" + "="*80)
        print("PERFORMANCE BENCHMARK RESULTS")
        print("="*80)
        
        for result in self.results:
            print(f"\nBenchmark: {result['name']}")
            print("-" * 40)
            
            if 'num_threads' in result:
                # Concurrent benchmark
                print(f"Threads: {result['num_threads']}")
                print(f"Iterations per thread: {result['iterations_per_thread']}")
                print(f"Total iterations: {result['total_iterations']}")
                print(f"Successful runs: {result['successful_runs']}")
                print(f"Success rate: {result['success_rate_percent']:.1f}%")
                print(f"Total time: {result['total_time_seconds']:.2f}s")
                print(f"Requests/second: {result['requests_per_second']:.0f}")
                print(f"Average time: {result['average_time_ms']:.2f}ms")
            else:
                # Sequential benchmark
                print(f"Iterations: {result['iterations']}")
                print(f"Successful runs: {result['successful_runs']}")
                print(f"Success rate: {result['success_rate_percent']:.1f}%")
                print(f"Average time: {result['average_time_ms']:.2f}ms")
                print(f"Min time: {result['min_time_ms']:.2f}ms")
                print(f"Max time: {result['max_time_ms']:.2f}ms")
                print(f"Total time: {result['total_time_ms']:.2f}ms")


def run_comprehensive_benchmark(verifier, test_jwt: str, iterations: int = 1000) -> Dict[str, Any]:
    """
    Run a comprehensive performance benchmark on a JWT verifier.
    
    Args:
        verifier: JWT verifier instance to benchmark
        test_jwt: Test JWT token to use for verification
        iterations: Number of iterations for each benchmark
        
    Returns:
        Dictionary containing comprehensive benchmark results
    """
    benchmark = PerformanceBenchmark()
    
    # Sequential benchmark
    def verify_jwt():
        try:
            return verifier.verify(test_jwt)
        except:
            pass  # Ignore verification errors for benchmarking
    
    sequential_result = benchmark.benchmark_function(
        verify_jwt, 
        iterations=iterations, 
        name="sequential_verification"
    )
    
    # Concurrent benchmark
    concurrent_result = benchmark.benchmark_concurrent_function(
        verify_jwt,
        num_threads=10,
        iterations_per_thread=iterations // 10,
        name="concurrent_verification"
    )
    
    # Get performance stats
    perf_summary = get_performance_summary()
    cache_stats = get_cache_sharing_stats()
    concurrency_stats = get_concurrency_stats()
    
    return {
        'sequential_benchmark': sequential_result,
        'concurrent_benchmark': concurrent_result,
        'performance_summary': perf_summary,
        'cache_stats': cache_stats,
        'concurrency_stats': concurrency_stats,
        'benchmark_results': benchmark.get_results()
    }


class MemoryProfiler:
    """
    Simple memory profiler for JWT operations.
    """
    
    def __init__(self):
        """Initialize memory profiler."""
        try:
            import psutil
            self.psutil = psutil
            self.process = psutil.Process()
            self.available = True
        except ImportError:
            self.psutil = None
            self.process = None
            self.available = False
    
    @contextmanager
    def profile_memory(self, operation_name: str = "operation"):
        """
        Context manager for profiling memory usage.
        
        Args:
            operation_name: Name of the operation being profiled
            
        Yields:
            Dictionary with memory information (if available)
        """
        if not self.available:
            yield {'available': False, 'message': 'psutil not available'}
            return
        
        # Force garbage collection before measurement
        import gc
        gc.collect()
        
        # Get initial memory
        initial_memory = self.process.memory_info()
        
        memory_info = {
            'available': True,
            'operation': operation_name,
            'initial_rss_mb': initial_memory.rss / (1024 * 1024),
            'initial_vms_mb': initial_memory.vms / (1024 * 1024)
        }
        
        try:
            yield memory_info
        finally:
            # Get final memory
            gc.collect()
            final_memory = self.process.memory_info()
            
            memory_info.update({
                'final_rss_mb': final_memory.rss / (1024 * 1024),
                'final_vms_mb': final_memory.vms / (1024 * 1024),
                'rss_delta_mb': (final_memory.rss - initial_memory.rss) / (1024 * 1024),
                'vms_delta_mb': (final_memory.vms - initial_memory.vms) / (1024 * 1024)
            })
    
    def get_current_memory_usage(self) -> Dict[str, Any]:
        """
        Get current memory usage information.
        
        Returns:
            Dictionary with current memory usage
        """
        if not self.available:
            return {'available': False, 'message': 'psutil not available'}
        
        memory_info = self.process.memory_info()
        return {
            'available': True,
            'rss_mb': memory_info.rss / (1024 * 1024),
            'vms_mb': memory_info.vms / (1024 * 1024),
            'percent': self.process.memory_percent()
        }


# Convenience functions for common performance operations
def quick_benchmark(func: Callable, iterations: int = 100, name: str = "operation") -> None:
    """
    Quick benchmark function with printed results.
    
    Args:
        func: Function to benchmark
        iterations: Number of iterations
        name: Name of the operation
    """
    benchmark = PerformanceBenchmark()
    result = benchmark.benchmark_function(func, iterations, name)
    
    print(f"\nQuick Benchmark: {name}")
    print(f"Iterations: {result['iterations']}")
    print(f"Success rate: {result['success_rate_percent']:.1f}%")
    print(f"Average time: {result['average_time_ms']:.2f}ms")
    print(f"Min/Max time: {result['min_time_ms']:.2f}ms / {result['max_time_ms']:.2f}ms")


def profile_memory_usage(func: Callable, operation_name: str = "operation") -> Dict[str, Any]:
    """
    Profile memory usage of a function.
    
    Args:
        func: Function to profile
        operation_name: Name of the operation
        
    Returns:
        Memory usage information
    """
    profiler = MemoryProfiler()
    
    with profiler.profile_memory(operation_name) as memory_info:
        func()
    
    return memory_info