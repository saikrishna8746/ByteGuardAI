"""ByteGuardAI - Robust Deep Learning Architecture for Malware Detection"""

__version__ = "1.0.0"
__author__ = "Sai Krishna"
__email__ = "saikrishna8746@github.com"

from .preprocessing.binary_parser import BinaryParser
from .preprocessing.feature_extractor import FeatureExtractor
from .models.hybrid_model import HybridMalwareDetector
from .inference.detector import MalwareDetector

__all__ = [
    "BinaryParser",
    "FeatureExtractor",
    "HybridMalwareDetector",
    "MalwareDetector",
]