"""
Data Normalizer for feature scaling and preprocessing
"""

import numpy as np
from sklearn.preprocessing import MinMaxScaler, StandardScaler
from typing import Tuple, Optional


class DataNormalizer:
    """Normalize and scale feature data"""
    
    def __init__(self, method: str = 'minmax'):
        """
        Initialize normalizer
        
        Args:
            method: Scaling method ('minmax' or 'standard')
        """
        self.method = method
        if method == 'minmax':
            self.scaler = MinMaxScaler()
        elif method == 'standard':
            self.scaler = StandardScaler()
        else:
            raise ValueError(f"Unknown scaling method: {method}")
        
        self.is_fitted = False
    
    def fit(self, X: np.ndarray) -> 'DataNormalizer':
        """
        Fit scaler on data
        
        Args:
            X: Input features (n_samples, n_features)
            
        Returns:
            Self for method chaining
        """
        self.scaler.fit(X)
        self.is_fitted = True
        return self
    
    def transform(self, X: np.ndarray) -> np.ndarray:
        """
        Transform data using fitted scaler
        
        Args:
            X: Input features
            
        Returns:
            Scaled features
        """
        if not self.is_fitted:
            raise RuntimeError("Normalizer must be fitted before transform")
        
        return self.scaler.transform(X)
    
    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        """
        Fit and transform data
        
        Args:
            X: Input features
            
        Returns:
            Scaled features
        """
        return self.scaler.fit_transform(X)
    
    def inverse_transform(self, X: np.ndarray) -> np.ndarray:
        """
        Inverse transform scaled data
        
        Args:
            X: Scaled features
            
        Returns:
            Original scale features
        """
        if not self.is_fitted:
            raise RuntimeError("Normalizer must be fitted before inverse_transform")
        
        return self.scaler.inverse_transform(X)
    
    def get_params(self) -> dict:
        """Get scaler parameters"""
        return {
            'method': self.method,
            'scale': getattr(self.scaler, 'scale_', None),
            'min': getattr(self.scaler, 'data_min_', None),
        }
    
    @staticmethod
    def clip_features(X: np.ndarray, min_val: float = 0.0, max_val: float = 1.0) -> np.ndarray:
        """
        Clip feature values to range
        
        Args:
            X: Input features
            min_val: Minimum value
            max_val: Maximum value
            
        Returns:
            Clipped features
        """
        return np.clip(X, min_val, max_val)