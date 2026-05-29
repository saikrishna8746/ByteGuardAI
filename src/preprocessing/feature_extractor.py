"""
Feature Extractor for malware detection
Extracts various features from binary files for ML models
"""

import numpy as np
from typing import Dict, List, Tuple
from collections import Counter
from .binary_parser import BinaryParser


class FeatureExtractor:
    """Extract features from PE files for malware detection"""
    
    def __init__(self, file_path: str):
        """
        Initialize feature extractor
        
        Args:
            file_path: Path to the executable file
        """
        self.file_path = file_path
        self.parser = BinaryParser(file_path)
        self.binary_info = None
        self.features = {}
        
    def extract_all_features(self) -> np.ndarray:
        """
        Extract all features from binary
        
        Returns:
            Numpy array of features (512 dimensions)
        """
        try:
            self.binary_info = self.parser.parse()
            
            # Extract different feature categories
            header_features = self._extract_header_features()
            section_features = self._extract_section_features()
            entropy_features = self._extract_entropy_features()
            byte_features = self._extract_byte_histogram_features()
            statistical_features = self._extract_statistical_features()
            
            # Concatenate all features
            all_features = np.concatenate([
                header_features,
                section_features,
                entropy_features,
                byte_features,
                statistical_features,
            ])
            
            # Pad or truncate to 512 dimensions
            if len(all_features) < 512:
                all_features = np.pad(all_features, (0, 512 - len(all_features)))
            else:
                all_features = all_features[:512]
            
            return all_features.astype(np.float32)
        except Exception as e:
            # Return zero vector on error
            return np.zeros(512, dtype=np.float32)
    
    def _extract_header_features(self) -> np.ndarray:
        """Extract PE header features"""
        features = []
        
        try:
            header_info = self.binary_info['header_info']
            
            # DOS header features
            dos_header = header_info.get('dos_header', {})
            features.append(float(dos_header.get('pe_offset', 0)))
            
            # File header features
            file_header = header_info.get('file_header', {})
            features.append(float(file_header.get('machine', 0)))
            features.append(float(file_header.get('num_sections', 0)))
            features.append(float(file_header.get('timestamp', 0)))
            features.append(float(file_header.get('characteristics', 0)))
            features.append(float(file_header.get('header_size', 0)))
            
            # Optional header features
            opt_header = header_info.get('optional_header', {})
            features.append(float(opt_header.get('magic', 0)))
            features.append(float(opt_header.get('entry_point', 0)))
            features.append(float(opt_header.get('image_base', 0)))
            features.append(float(opt_header.get('subsystem', 0)))
            
            features.append(float(self.binary_info.get('file_size', 0)))
            
        except Exception as e:
            features = [0.0] * 11
        
        return np.array(features, dtype=np.float32)
    
    def _extract_section_features(self) -> np.ndarray:
        """Extract section-related features"""
        features = []
        
        try:
            sections = self.binary_info['sections']
            
            # Number of sections
            features.append(float(len(sections)))
            
            # Section features (up to 5 sections)
            for i in range(min(5, len(sections))):
                section = sections[i]
                features.append(float(section.get('virtual_size', 0)))
                features.append(float(section.get('virtual_address', 0)))
                features.append(float(section.get('raw_size', 0)))
                features.append(float(section.get('raw_pointer', 0)))
                features.append(float(section.get('characteristics', 0)))
            
            # Pad to 26 features (1 + 5*5)
            while len(features) < 26:
                features.append(0.0)
            
        except Exception as e:
            features = [0.0] * 26
        
        return np.array(features, dtype=np.float32)
    
    def _extract_entropy_features(self) -> np.ndarray:
        """Extract entropy-related features"""
        features = []
        
        try:
            # Overall file entropy
            entropy = self.parser.get_entropy()
            features.append(entropy)
            
            # Section-wise entropy
            binary_data = self.parser.binary_data
            sections = self.binary_info['sections']
            
            for i, section in enumerate(sections[:5]):  # Up to 5 sections
                try:
                    raw_ptr = section.get('raw_pointer', 0)
                    raw_size = section.get('raw_size', 0)
                    
                    if raw_ptr + raw_size <= len(binary_data) and raw_size > 0:
                        section_data = binary_data[raw_ptr:raw_ptr+raw_size]
                        section_entropy = self._calculate_entropy(section_data)
                        features.append(section_entropy)
                    else:
                        features.append(0.0)
                except:
                    features.append(0.0)
            
            # Pad to 6 features
            while len(features) < 6:
                features.append(0.0)
            
        except Exception as e:
            features = [0.0] * 6
        
        return np.array(features, dtype=np.float32)
    
    def _extract_byte_histogram_features(self) -> np.ndarray:
        """Extract byte histogram features"""
        features = []
        
        try:
            binary_bytes = self.parser.get_binary_bytes(max_size=4096)
            
            # Byte frequency histogram (256 values)
            histogram = np.bincount(binary_bytes, minlength=256)
            # Normalize
            histogram = histogram / (len(binary_bytes) + 1)
            features.extend(histogram.tolist())
            
        except Exception as e:
            features = [0.0] * 256
        
        return np.array(features, dtype=np.float32)
    
    def _extract_statistical_features(self) -> np.ndarray:
        """Extract statistical features from binary"""
        features = []
        
        try:
            binary_bytes = self.parser.get_binary_bytes(max_size=4096)
            
            # Statistical measures
            features.append(float(np.mean(binary_bytes)))
            features.append(float(np.std(binary_bytes)))
            features.append(float(np.min(binary_bytes)))
            features.append(float(np.max(binary_bytes)))
            features.append(float(np.median(binary_bytes)))
            
            # Quartiles
            features.append(float(np.percentile(binary_bytes, 25)))
            features.append(float(np.percentile(binary_bytes, 75)))
            
            # Skewness and kurtosis approximation
            features.append(float(np.mean(binary_bytes**3) / (np.std(binary_bytes)**3 + 1e-6)))
            
            # Byte diversity
            unique_bytes = len(np.unique(binary_bytes))
            features.append(float(unique_bytes))
            
        except Exception as e:
            features = [0.0] * 9
        
        return np.array(features, dtype=np.float32)
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        if len(data) == 0:
            return 0.0
        
        byte_counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        probabilities = byte_counts / len(data)
        entropy = -np.sum(probabilities[probabilities > 0] * np.log2(probabilities[probabilities > 0]))
        return entropy
    
    def get_feature_names(self) -> List[str]:
        """Get list of feature names"""
        names = []
        
        # Header features
        names.extend([
            'pe_offset', 'machine', 'num_sections', 'timestamp',
            'characteristics', 'header_size', 'magic', 'entry_point',
            'image_base', 'subsystem', 'file_size'
        ])
        
        # Section features
        names.append('total_sections')
        for i in range(5):
            names.extend([
                f'section_{i}_virtual_size', f'section_{i}_virtual_addr',
                f'section_{i}_raw_size', f'section_{i}_raw_ptr',
                f'section_{i}_characteristics'
            ])
        
        # Entropy features
        names.append('file_entropy')
        for i in range(5):
            names.append(f'section_{i}_entropy')
        
        # Byte histogram (256 values)
        for i in range(256):
            names.append(f'byte_freq_{i}')
        
        # Statistical features
        names.extend([
            'mean', 'std', 'min', 'max', 'median',
            'q25', 'q75', 'skewness', 'unique_bytes'
        ])
        
        return names