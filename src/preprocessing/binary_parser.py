"""
Binary Parser for Windows PE file analysis
Extracts PE headers and basic information from executable files
"""

import struct
import hashlib
from pathlib import Path
from typing import Dict, List, Tuple, Optional
import numpy as np


class BinaryParser:
    """Parse Windows PE (Portable Executable) files"""
    
    # PE Magic numbers
    MZ_HEADER = b'MZ'
    PE_SIGNATURE = b'PE\0\0'
    
    def __init__(self, file_path: str):
        """
        Initialize binary parser
        
        Args:
            file_path: Path to the executable file
        """
        self.file_path = Path(file_path)
        self.binary_data = None
        self.header_info = {}
        self.sections = []
        self.imports = []
        
    def parse(self) -> Dict:
        """
        Parse the binary file and extract features
        
        Returns:
            Dictionary containing parsed information
        """
        try:
            with open(self.file_path, 'rb') as f:
                self.binary_data = f.read()
            
            # Extract PE header information
            self._parse_dos_header()
            self._parse_pe_signature()
            self._parse_file_header()
            self._parse_optional_header()
            self._parse_sections()
            
            return {
                'file_path': str(self.file_path),
                'file_size': len(self.binary_data),
                'md5': self._calculate_hash('md5'),
                'sha256': self._calculate_hash('sha256'),
                'header_info': self.header_info,
                'sections': self.sections,
                'is_valid_pe': self._is_valid_pe(),
            }
        except Exception as e:
            raise ValueError(f"Failed to parse binary file: {str(e)}")
    
    def _parse_dos_header(self) -> None:
        """Parse DOS header"""
        if len(self.binary_data) < 64:
            raise ValueError("File too small to be a valid PE file")
        
        magic = self.binary_data[0:2]
        if magic != self.MZ_HEADER:
            raise ValueError("Invalid PE file signature")
        
        # Get PE offset from DOS header
        pe_offset = struct.unpack('<I', self.binary_data[60:64])[0]
        self.header_info['dos_header'] = {
            'magic': magic,
            'pe_offset': pe_offset,
        }
    
    def _parse_pe_signature(self) -> None:
        """Parse PE signature"""
        pe_offset = self.header_info['dos_header']['pe_offset']
        if pe_offset + 4 > len(self.binary_data):
            raise ValueError("Invalid PE offset")
        
        pe_sig = self.binary_data[pe_offset:pe_offset+4]
        self.header_info['pe_signature_offset'] = pe_offset
    
    def _parse_file_header(self) -> None:
        """Parse PE file header"""
        pe_offset = self.header_info['pe_signature_offset'] + 4
        
        if pe_offset + 20 > len(self.binary_data):
            raise ValueError("Invalid file header")
        
        header_data = self.binary_data[pe_offset:pe_offset+20]
        (machine, num_sections, timestamp, sym_table_ptr, 
         num_symbols, header_size, characteristics) = struct.unpack('<HHIIIHH', header_data)
        
        self.header_info['file_header'] = {
            'machine': machine,
            'num_sections': num_sections,
            'timestamp': timestamp,
            'characteristics': characteristics,
            'header_size': header_size,
        }
    
    def _parse_optional_header(self) -> None:
        """Parse optional header"""
        pe_offset = self.header_info['pe_signature_offset'] + 4 + 20
        
        if pe_offset + 96 > len(self.binary_data):
            return
        
        try:
            magic = struct.unpack('<H', self.binary_data[pe_offset:pe_offset+2])[0]
            is_64bit = magic == 0x20b
            
            self.header_info['optional_header'] = {
                'magic': magic,
                'is_64bit': is_64bit,
                'entry_point': self._extract_entry_point(pe_offset),
                'image_base': self._extract_image_base(pe_offset),
                'subsystem': self._extract_subsystem(pe_offset),
            }
        except Exception as e:
            self.header_info['optional_header'] = {}
    
    def _extract_entry_point(self, base_offset: int) -> int:
        """Extract entry point from optional header"""
        try:
            entry_point = struct.unpack('<I', self.binary_data[base_offset+16:base_offset+20])[0]
            return entry_point
        except:
            return 0
    
    def _extract_image_base(self, base_offset: int) -> int:
        """Extract image base from optional header"""
        try:
            image_base = struct.unpack('<Q', self.binary_data[base_offset+24:base_offset+32])[0]
            return image_base
        except:
            return 0
    
    def _extract_subsystem(self, base_offset: int) -> int:
        """Extract subsystem from optional header"""
        try:
            subsystem = struct.unpack('<H', self.binary_data[base_offset+68:base_offset+70])[0]
            return subsystem
        except:
            return 0
    
    def _parse_sections(self) -> None:
        """Parse PE sections"""
        pe_offset = self.header_info['pe_signature_offset']
        num_sections = self.header_info['file_header']['num_sections']
        section_offset = pe_offset + 4 + 20 + self.header_info['file_header']['header_size']
        
        for i in range(num_sections):
            section_header_offset = section_offset + (i * 40)
            if section_header_offset + 40 > len(self.binary_data):
                break
            
            section_data = self.binary_data[section_header_offset:section_header_offset+40]
            section_name = section_data[0:8].rstrip(b'\0').decode('utf-8', errors='ignore')
            
            (virtual_size, virtual_addr, raw_size, 
             raw_ptr, _, _, _, characteristics) = struct.unpack('<IIIIHHI', section_data[8:40])
            
            self.sections.append({
                'name': section_name,
                'virtual_size': virtual_size,
                'virtual_address': virtual_addr,
                'raw_size': raw_size,
                'raw_pointer': raw_ptr,
                'characteristics': characteristics,
            })
    
    def get_binary_bytes(self, max_size: int = 512) -> np.ndarray:
        """
        Get binary bytes as array
        
        Args:
            max_size: Maximum bytes to extract
            
        Returns:
            Numpy array of byte values
        """
        size = min(max_size, len(self.binary_data))
        return np.frombuffer(self.binary_data[:size], dtype=np.uint8)
    
    def get_entropy(self) -> float:
        """
        Calculate Shannon entropy of the binary
        
        Returns:
            Entropy value (0-8)
        """
        byte_counts = np.bincount(np.frombuffer(self.binary_data, dtype=np.uint8), minlength=256)
        probabilities = byte_counts / len(self.binary_data)
        entropy = -np.sum(probabilities[probabilities > 0] * np.log2(probabilities[probabilities > 0]))
        return entropy
    
    def _calculate_hash(self, algorithm: str) -> str:
        """Calculate hash of binary"""
        if algorithm == 'md5':
            return hashlib.md5(self.binary_data).hexdigest()
        elif algorithm == 'sha256':
            return hashlib.sha256(self.binary_data).hexdigest()
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    def _is_valid_pe(self) -> bool:
        """Check if file is a valid PE"""
        try:
            return (self.header_info.get('dos_header', {}).get('magic') == self.MZ_HEADER and
                    self.header_info.get('pe_signature_offset') is not None)
        except:
            return False