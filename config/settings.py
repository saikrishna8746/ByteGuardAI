"""
Configuration settings for ByteGuardAI
"""

import os
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
LOGS_DIR = BASE_DIR / "logs"

# Create directories if they don't exist
for directory in [DATA_DIR, MODELS_DIR, LOGS_DIR]:
    directory.mkdir(exist_ok=True)

# Model Configuration
MODEL_CONFIG = {
    "cnn": {
        "input_shape": (512,),
        "conv_filters": [64, 128, 256],
        "kernel_size": 3,
        "pool_size": 2,
        "dropout_rate": 0.5,
        "dense_units": [256, 128, 64],
    },
    "lstm": {
        "input_shape": (100, 64),
        "lstm_units": [128, 64],
        "dropout_rate": 0.5,
        "bidirectional": True,
        "dense_units": [64, 32],
    },
    "hybrid": {
        "cnn_filters": [32, 64, 128],
        "lstm_units": [64, 32],
        "dropout_rate": 0.4,
        "dense_units": [128, 64],
    }
}

# Training Configuration
TRAINING_CONFIG = {
    "batch_size": 32,
    "epochs": 100,
    "validation_split": 0.2,
    "learning_rate": 0.001,
    "optimizer": "adam",
    "loss": "binary_crossentropy",
    "metrics": ["accuracy", "precision", "recall", "auc"],
}

# Data Configuration
DATA_CONFIG = {
    "test_size": 0.2,
    "random_state": 42,
    "feature_scaling": "minmax",
    "feature_extraction": "pe_headers",
    "max_file_size": 10 * 1024 * 1024,  # 10MB
}

# API Configuration
API_CONFIG = {
    "host": "0.0.0.0",
    "port": 5000,
    "debug": False,
    "max_upload_size": 50 * 1024 * 1024,  # 50MB
    "allowed_extensions": [".exe", ".dll", ".sys"],
}

# Logging Configuration
LOGGING_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    "log_file": LOGS_DIR / "byteguardai.log",
    "log_level": "INFO",
}

# Feature Configuration
FEATURES_CONFIG = {
    "pe_headers": True,
    "imports": True,
    "sections": True,
    "entropy": True,
    "byte_histogram": True,
    "statistical": True,
    "n_gram": True,
}

# Prediction Thresholds
PREDICTION_THRESHOLDS = {
    "high_confidence": 0.9,
    "medium_confidence": 0.7,
    "low_confidence": 0.5,
}

# Risk Levels
RISK_LEVELS = {
    "high": (0.8, 1.0),
    "medium": (0.5, 0.8),
    "low": (0.0, 0.5),
}

# Device Configuration
DEVICE_CONFIG = {
    "use_gpu": True,
    "gpu_memory_fraction": 0.8,
    "threads": -1,  # -1 means use all available cores
}

# Environment Variables
DEBUG = os.getenv("DEBUG", "False").lower() == "true"
PRODUCTION = os.getenv("ENVIRONMENT", "development") == "production"
MODEL_PATH = os.getenv("MODEL_PATH", str(MODELS_DIR / "trained_models" / "hybrid_model.h5"))