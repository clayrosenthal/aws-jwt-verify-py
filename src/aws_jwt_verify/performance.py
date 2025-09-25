"""
Performance Monitoring and Optimization

This module provides performance monitoring, metrics collection, and optimization
utilities for JWT verification operations.
"""

import time
import threading
import weakref
from typing import Dict, Any, Optional, List, Callable, NamedTuple
from dataclasses import dataclass, field
from collections import defaultdict, deque
from contextlib import contextmanager


class PerformanceMetrics(NamedTuple):
    """Performance metrics for JWT verification operations."""
    operation: str
    duration_ms: float
    success: bool
    cache_hit: bool = False
    jwks_fetch: bool = False
    error_type: Optional[str] = None


@dataclass
class PerformanceStats:
    """Aggregated performance statistics."""
    total_operations: int = 0
    successful_operations: int = 0
    failed_operations: int = 0
    total_duration_ms: float = 0.0
    min_duration_ms: float = float('inf')
    max_duration_ms: float = 0.0
    cache_hits: int = 0
    cache_misses: int = 0
    jwks_fetches: int = 0
    error_counts: Dict[str, int] = field(default_factory=dict)
    
    @property
    def average_duration_ms(self) -> float:
        """Calculate average operation duration."""
        return self.total_duration_ms / self.total_operations if self.total_operations > 0 else 0.0
    
    @property
    def success_rate(self) -> float:
        """Calculate success rate as percentage."""
        return (self.successful_operations / self.total_operations * 100) if self.total_operations > 0 else 0.0
    
    @property
    def cache_hit_rate(self) -> float:
        """Calculate cache hit rate as percentage."""
        total_cache_operations = self.cache_hits + self.cache_misses
        return (self.cache_hits / total_cache_operations * 100) if total_cache_operations > 0 else 0.0


class PerformanceMonitor:
    """
    Performance monitoring and metrics collection for JWT verification.
    
    This class provides thread-safe performance monitoring capabilities
    including operation timing, cache hit/miss tracking, and error categorization.
    """
    
    def __init__(self, max_recent_metrics: int = 1000):
        """
        Initialize performance monitor.
        
        Args:
            max_recent_metrics: Maximum number of recent metrics to keep in memory
        """
        self.max_recent_metrics = max_recent_metrics
        self._stats = PerformanceStats()
        self._recent_metrics: deque = deque(maxlen=max_recent_metrics)
        self._lock = threading.RLock()
        self._operation_counters = defaultdict(int)
    
    @contextmanager
    def measure_operation(self, operation: str, cache_hit: bool = False, jwks_fetch: bool = False):
        """
        Context manager for measuring operation performance.
        
        Args:
            operation: Name of the operation being measured
            cache_hit: Whether this operation resulted in a cache hit
            jwks_fetch: Whether this operation required JWKS fetching
            
        Yields:
            None
            
        Example:
            with monitor.measure_operation("jwt_verification"):
                # Perform JWT verification
                result = verify_jwt(token)
        """
        start_time = time.perf_counter()
        success = False
        error_type = None
        
        try:
            yield
            success = True
        except Exception as e:
            error_type = type(e).__name__
            raise
        finally:
            end_time = time.perf_counter()
            duration_ms = (end_time - start_time) * 1000
            
            metric = PerformanceMetrics(
                operation=operation,
                duration_ms=duration_ms,
                success=success,
                cache_hit=cache_hit,
                jwks_fetch=jwks_fetch,
                error_type=error_type
            )
            
            self._record_metric(metric)
    
    def _record_metric(self, metric: PerformanceMetrics) -> None:
        """Record a performance metric."""
        with self._lock:
            # Update aggregated stats
            self._stats.total_operations += 1
            self._stats.total_duration_ms += metric.duration_ms
            
            if metric.success:
                self._stats.successful_operations += 1
            else:
                self._stats.failed_operations += 1
                if metric.error_type:
                    self._stats.error_counts[metric.error_type] = (
                        self._stats.error_counts.get(metric.error_type, 0) + 1
                    )
            
            # Update duration bounds
            self._stats.min_duration_ms = min(self._stats.min_duration_ms, metric.duration_ms)
            self._stats.max_duration_ms = max(self._stats.max_duration_ms, metric.duration_ms)
            
            # Update cache stats
            if metric.cache_hit:
                self._stats.cache_hits += 1
            else:
                self._stats.cache_misses += 1
            
            # Update JWKS fetch stats
            if metric.jwks_fetch:
                self._stats.jwks_fetches += 1
            
            # Update operation counters
            self._operation_counters[metric.operation] += 1
            
            # Store recent metric
            self._recent_metrics.append(metric)
    
    def get_stats(self) -> PerformanceStats:
        """Get current performance statistics."""
        with self._lock:
            # Create a copy to avoid race conditions
            stats_copy = PerformanceStats(
                total_operations=self._stats.total_operations,
                successful_operations=self._stats.successful_operations,
                failed_operations=self._stats.failed_operations,
                total_duration_ms=self._stats.total_duration_ms,
                min_duration_ms=self._stats.min_duration_ms if self._stats.min_duration_ms != float('inf') else 0.0,
                max_duration_ms=self._stats.max_duration_ms,
                cache_hits=self._stats.cache_hits,
                cache_misses=self._stats.cache_misses,
                jwks_fetches=self._stats.jwks_fetches,
                error_counts=self._stats.error_counts.copy()
            )
            return stats_copy
    
    def get_recent_metrics(self, count: Optional[int] = None) -> List[PerformanceMetrics]:
        """
        Get recent performance metrics.
        
        Args:
            count: Number of recent metrics to return (None for all)
            
        Returns:
            List of recent performance metrics
        """
        with self._lock:
            metrics = list(self._recent_metrics)
            if count is not None:
                metrics = metrics[-count:]
            return metrics
    
    def get_operation_stats(self) -> Dict[str, int]:
        """Get operation counts by operation type."""
        with self._lock:
            return dict(self._operation_counters)
    
    def reset_stats(self) -> None:
        """Reset all performance statistics."""
        with self._lock:
            self._stats = PerformanceStats()
            self._recent_metrics.clear()
            self._operation_counters.clear()
    
    def get_performance_summary(self) -> Dict[str, Any]:
        """Get a comprehensive performance summary."""
        stats = self.get_stats()
        operation_stats = self.get_operation_stats()
        
        return {
            'total_operations': stats.total_operations,
            'success_rate_percent': round(stats.success_rate, 2),
            'average_duration_ms': round(stats.average_duration_ms, 2),
            'min_duration_ms': round(stats.min_duration_ms, 2),
            'max_duration_ms': round(stats.max_duration_ms, 2),
            'cache_hit_rate_percent': round(stats.cache_hit_rate, 2),
            'jwks_fetches': stats.jwks_fetches,
            'error_counts': stats.error_counts,
            'operation_counts': operation_stats
        }


class ConcurrentRequestHandler:
    """Handle concurrent request limiting and coordination."""
    
    def __init__(self, max_concurrent_jwks_fetches: int = 10):
        """
        Initialize concurrent request handler.
        
        Args:
            max_concurrent_jwks_fetches: Maximum concurrent JWKS fetches allowed
        """
        self.max_concurrent_jwks_fetches = max_concurrent_jwks_fetches
        self._jwks_semaphores = {}
        self._lock = threading.Lock()
        self._stats = {
            'total_requests': 0,
            'concurrent_requests': 0,
            'max_concurrent_reached': 0
        }
    
    def limit_concurrent_jwks_fetch(self, uri: str):
        """
        Context manager to limit concurrent JWKS fetches for a URI.
        
        Args:
            uri: JWKS URI to limit fetches for
            
        Returns:
            Context manager for limiting concurrent access
        """
        return self._ConcurrentFetchContext(self, uri)
    
    def get_concurrency_stats(self) -> Dict[str, Any]:
        """Get concurrency statistics."""
        with self._lock:
            return self._stats.copy()
    
    def _get_semaphore(self, uri: str) -> threading.Semaphore:
        """Get or create semaphore for URI."""
        with self._lock:
            if uri not in self._jwks_semaphores:
                self._jwks_semaphores[uri] = threading.Semaphore(self.max_concurrent_jwks_fetches)
            return self._jwks_semaphores[uri]
    
    class _ConcurrentFetchContext:
        """Context manager for concurrent fetch limiting."""
        
        def __init__(self, handler: 'ConcurrentRequestHandler', uri: str):
            self.handler = handler
            self.uri = uri
            self.semaphore = handler._get_semaphore(uri)
            self.acquired = False
        
        def __enter__(self):
            self.semaphore.acquire()
            self.acquired = True
            
            with self.handler._lock:
                self.handler._stats['total_requests'] += 1
                self.handler._stats['concurrent_requests'] += 1
                if self.handler._stats['concurrent_requests'] > self.handler._stats['max_concurrent_reached']:
                    self.handler._stats['max_concurrent_reached'] = self.handler._stats['concurrent_requests']
            
            return self
        
        def __exit__(self, exc_type, exc_val, exc_tb):
            if self.acquired:
                self.semaphore.release()
                
                with self.handler._lock:
                    self.handler._stats['concurrent_requests'] -= 1


class OptimizedJwtProcessor:
    """Optimized JWT processing utilities for performance."""
    
    @staticmethod
    def extract_header_claims_efficiently(jwt_token: str) -> Dict[str, Any]:
        """
        Extract header and payload claims efficiently without full parsing.
        
        Args:
            jwt_token: JWT token string
            
        Returns:
            Dictionary with 'header' and 'payload' keys
        """
        try:
            parts = jwt_token.split('.')
            if len(parts) != 3:
                return {}
            
            import base64
            import json
            
            # Decode header
            header_padded = parts[0] + '=' * (4 - len(parts[0]) % 4)
            header_bytes = base64.urlsafe_b64decode(header_padded)
            header = json.loads(header_bytes.decode('utf-8'))
            
            # Decode payload
            payload_padded = parts[1] + '=' * (4 - len(parts[1]) % 4)
            payload_bytes = base64.urlsafe_b64decode(payload_padded)
            payload = json.loads(payload_bytes.decode('utf-8'))
            
            return {
                'header': header,
                'payload': payload
            }
        except Exception:
            return {}
    
    @staticmethod
    def pre_validate_jwt_structure(jwt_token: str) -> bool:
        """
        Pre-validate JWT structure for early rejection.
        
        Args:
            jwt_token: JWT token string
            
        Returns:
            True if structure is valid, False otherwise
        """
        if not jwt_token or not isinstance(jwt_token, str):
            return False
        
        parts = jwt_token.split('.')
        if len(parts) != 3:
            return False
        
        # Check that header and payload are not empty (signature can be empty for 'none' algorithm)
        if not parts[0] or not parts[1]:
            return False
        
        # Basic base64url validation (signature can be empty)
        import re
        base64url_pattern = re.compile(r'^[A-Za-z0-9_-]*$')
        
        for i, part in enumerate(parts):
            # Allow empty signature (part 2)
            if i == 2 and part == '':
                continue
            if not base64url_pattern.match(part):
                return False
        
        return True


class SharedCacheManager:
    """
    Manager for sharing JWKS cache instances between multiple verifiers.
    
    This class provides efficient cache sharing to reduce memory usage
    and improve performance when multiple verifiers are used.
    """
    
    _instance = None
    _lock = threading.Lock()
    
    def __new__(cls):
        """Singleton pattern for shared cache manager."""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        """Initialize shared cache manager."""
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._caches: Dict[str, Any] = {}  # Cache instances by configuration key
        self._cache_refs: Dict[str, List] = defaultdict(list)  # Weak references to verifiers using each cache
        self._lock = threading.RLock()
        self._initialized = True
    
    def get_shared_cache(self, cache_config: Dict[str, Any], cache_class: type) -> Any:
        """
        Get or create a shared cache instance.
        
        Args:
            cache_config: Configuration parameters for the cache
            cache_class: Cache class to instantiate
            
        Returns:
            Shared cache instance
        """
        # Create a configuration key for cache sharing
        config_key = self._create_config_key(cache_config)
        
        with self._lock:
            # Check if we already have a cache for this configuration
            if config_key in self._caches:
                cache = self._caches[config_key]
                # Verify the cache is still valid (not garbage collected)
                if cache is not None:
                    return cache
                else:
                    # Clean up stale reference
                    del self._caches[config_key]
            
            # Create new cache instance
            cache = cache_class(**cache_config)
            self._caches[config_key] = cache
            
            return cache
    
    def register_verifier(self, verifier, cache_config: Dict[str, Any]) -> None:
        """
        Register a verifier as using a specific cache configuration.
        
        Args:
            verifier: Verifier instance
            cache_config: Cache configuration used by the verifier
        """
        config_key = self._create_config_key(cache_config)
        
        with self._lock:
            # Use weak reference to avoid circular references
            weak_ref = weakref.ref(verifier, lambda ref: self._cleanup_verifier_ref(config_key, ref))
            self._cache_refs[config_key].append(weak_ref)
    
    def _create_config_key(self, cache_config: Dict[str, Any]) -> str:
        """Create a unique key for cache configuration."""
        # Sort keys for consistent hashing
        sorted_items = sorted(cache_config.items())
        return str(hash(tuple(sorted_items)))
    
    def _cleanup_verifier_ref(self, config_key: str, weak_ref) -> None:
        """Clean up weak reference when verifier is garbage collected."""
        with self._lock:
            if config_key in self._cache_refs:
                try:
                    self._cache_refs[config_key].remove(weak_ref)
                    
                    # If no more verifiers are using this cache, clean it up
                    if not self._cache_refs[config_key]:
                        del self._cache_refs[config_key]
                        if config_key in self._caches:
                            del self._caches[config_key]
                except ValueError:
                    # Reference already removed
                    pass
    
    def get_cache_usage_stats(self) -> Dict[str, Any]:
        """Get statistics about cache usage."""
        with self._lock:
            return {
                'total_shared_caches': len(self._caches),
                'cache_configurations': list(self._caches.keys()),
                'verifier_counts_per_cache': {
                    config_key: len([ref for ref in refs if ref() is not None])
                    for config_key, refs in self._cache_refs.items()
                }
            }


class OptimizedJwtProcessor:
    """
    Memory-efficient JWT processing utilities.
    
    This class provides optimized JWT processing methods that minimize
    memory allocation and improve performance for high-throughput scenarios.
    """
    
    @staticmethod
    def extract_header_claims_efficiently(jwt_token: str) -> tuple:
        """
        Extract header and essential claims without full parsing.
        
        This method extracts only the necessary information for initial
        validation without creating full parsed objects.
        
        Args:
            jwt_token: JWT token string
            
        Returns:
            Tuple of (algorithm, key_id, issuer, expiration)
            
        Raises:
            ValueError: If JWT format is invalid
        """
        try:
            # Split JWT without validation
            parts = jwt_token.split('.')
            if len(parts) != 3:
                raise ValueError("Invalid JWT format")
            
            # Decode header efficiently
            header_data = OptimizedJwtProcessor._decode_jwt_part_minimal(parts[0])
            alg = header_data.get('alg')
            kid = header_data.get('kid')
            
            # Decode payload for essential claims only
            payload_data = OptimizedJwtProcessor._decode_jwt_part_minimal(parts[1])
            iss = payload_data.get('iss')
            exp = payload_data.get('exp')
            
            return alg, kid, iss, exp
            
        except Exception as e:
            raise ValueError(f"Failed to extract JWT claims: {e}")
    
    @staticmethod
    def _decode_jwt_part_minimal(encoded_part: str) -> Dict[str, Any]:
        """
        Decode JWT part with minimal memory allocation.
        
        Args:
            encoded_part: Base64URL encoded JWT part
            
        Returns:
            Decoded JSON data
        """
        import json
        import base64
        
        # Add padding if necessary
        padding = 4 - (len(encoded_part) % 4)
        if padding != 4:
            encoded_part += '=' * padding
        
        # Decode base64
        decoded_bytes = base64.urlsafe_b64decode(encoded_part)
        
        # Parse JSON with minimal object creation
        return json.loads(decoded_bytes.decode('utf-8'))
    
    @staticmethod
    def pre_validate_jwt_structure(jwt_token: str) -> bool:
        """
        Quickly validate JWT structure without full parsing.
        
        Args:
            jwt_token: JWT token string
            
        Returns:
            True if structure appears valid, False otherwise
        """
        if not jwt_token or not isinstance(jwt_token, str):
            return False
        
        # Check basic structure
        parts = jwt_token.split('.')
        if len(parts) != 3:
            return False
        
        # Check that all parts are non-empty and contain valid base64url characters
        for part in parts:
            if not part:
                return False
            # Basic character validation (base64url uses A-Z, a-z, 0-9, -, _)
            if not all(c.isalnum() or c in '-_' for c in part):
                return False
        
        return True


class ConcurrentRequestHandler:
    """
    Utilities for handling concurrent JWT verification requests efficiently.
    
    This class provides thread-safe utilities and optimizations for
    high-concurrency scenarios.
    """
    
    def __init__(self, max_concurrent_jwks_fetches: int = 5):
        """
        Initialize concurrent request handler.
        
        Args:
            max_concurrent_jwks_fetches: Maximum concurrent JWKS fetch operations
        """
        self.max_concurrent_jwks_fetches = max_concurrent_jwks_fetches
        self._jwks_fetch_semaphore = threading.Semaphore(max_concurrent_jwks_fetches)
        self._active_fetches: Dict[str, threading.Event] = {}
        self._fetch_lock = threading.Lock()
    
    @contextmanager
    def limit_concurrent_jwks_fetch(self, jwks_uri: str):
        """
        Context manager to limit concurrent JWKS fetches for the same URI.
        
        This prevents multiple threads from fetching the same JWKS simultaneously,
        which can happen during cache misses.
        
        Args:
            jwks_uri: JWKS URI being fetched
            
        Yields:
            None
        """
        # Check if there's already an active fetch for this URI
        with self._fetch_lock:
            if jwks_uri in self._active_fetches:
                # Wait for the existing fetch to complete
                fetch_event = self._active_fetches[jwks_uri]
            else:
                # Start a new fetch
                fetch_event = threading.Event()
                self._active_fetches[jwks_uri] = fetch_event
                fetch_event = None  # This thread will do the fetch
        
        if fetch_event is not None:
            # Wait for another thread to complete the fetch
            fetch_event.wait()
            return
        
        # This thread will perform the fetch
        try:
            with self._jwks_fetch_semaphore:
                yield
        finally:
            # Signal completion and clean up
            with self._fetch_lock:
                if jwks_uri in self._active_fetches:
                    event = self._active_fetches.pop(jwks_uri)
                    event.set()
    
    def get_concurrency_stats(self) -> Dict[str, Any]:
        """Get statistics about concurrent operations."""
        with self._fetch_lock:
            return {
                'max_concurrent_jwks_fetches': self.max_concurrent_jwks_fetches,
                'available_jwks_fetch_permits': self._jwks_fetch_semaphore._value,
                'active_jwks_fetches': len(self._active_fetches),
                'active_jwks_uris': list(self._active_fetches.keys())
            }


# Global instances for shared use
_global_performance_monitor = None
_global_shared_cache_manager = None
_global_concurrent_handler = None


def get_global_performance_monitor() -> PerformanceMonitor:
    """Get the global performance monitor instance."""
    global _global_performance_monitor
    if _global_performance_monitor is None:
        _global_performance_monitor = PerformanceMonitor()
    return _global_performance_monitor


def get_global_shared_cache_manager() -> SharedCacheManager:
    """Get the global shared cache manager instance."""
    global _global_shared_cache_manager
    if _global_shared_cache_manager is None:
        _global_shared_cache_manager = SharedCacheManager()
    return _global_shared_cache_manager


def get_global_concurrent_handler() -> ConcurrentRequestHandler:
    """Get the global concurrent request handler instance."""
    global _global_concurrent_handler
    if _global_concurrent_handler is None:
        _global_concurrent_handler = ConcurrentRequestHandler()
    return _global_concurrent_handler