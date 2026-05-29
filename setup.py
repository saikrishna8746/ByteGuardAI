#!/usr/bin/env python
# -*- coding: utf-8 -*-

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="byteguardai",
    version="1.0.0",
    author="Sai Krishna",
    author_email="saikrishna8746@github.com",
    description="A Robust Deep Learning Architecture for Proactive Malware Detection in Windows Executables",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/saikrishna8746/ByteGuardAI",
    project_urls={
        "Bug Tracker": "https://github.com/saikrishna8746/ByteGuardAI/issues",
        "Documentation": "https://github.com/saikrishna8746/ByteGuardAI/tree/main/docs",
        "Source Code": "https://github.com/saikrishna8746/ByteGuardAI",
    },
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Science/Research",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "byteguardai=src.cli:main",
        ],
    },
    keywords="malware detection deep learning CNN LSTM neural network security",
    zip_safe=False,
)