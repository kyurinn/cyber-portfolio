"""
    // English
    Script for checking the digital footprint of a file, it constantly reads 64kb
    of the file in a loop, and prints its SHA-256.

    // Spanish
    Script para revisar la huella de un archivo, constantemente lee 64kb de archivo
    en un loop, e imprime su SHA-256.
"""

# Imports X - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - X

import sys                              # To read args from the terminal.
import hashlib                          # To calculate the SHA-256.
from pathlib import Path                # To check if a route & file exists.

# Constants X - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - X

MAXCHUNK = 65536                        # 64kb.

# Functions X - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - X

def calculateSHA256(route) -> str:
    hasher = hashlib.sha256()           # Initialize counter.
    
    with open(route, "rb") as f:        # Open the file with a binary lecture mode.
        block = f.read(MAXCHUNK)
        
        while block != b"":             # b"" Its like empty bytes.
            hasher.update(block)
            block = f.read(MAXCHUNK)
        
    return hasher.hexdigest()

def isValid(h: str) -> bool:            # Check if the SHA-256 is valid.
    
    if len(h) != 64:
        return False
    for c in h:
        if c not in "0123456789abcdef":
            return False
    
    return True

def printUSE():                         # Explanation on bad use.
    print("Use: python3 02_hash_integrity.py <file> [expected_hash]")

# Main X - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - X

def main() -> None:

    file_route: str = ""                # Initialize var.
    expected_hash: str | None = None    # Initialize var.
    actual_hash: str = ""               # Initialize var.

    if len(sys.argv) < 2:               # Explanation on bad use.
        printUSE()
        sys.exit(1)
    
    file_route = sys.argv[1]
    
    if len(sys.argv) >= 3:                              # Error case.
        expected_hash = sys.argv[2].lower()
        if not isValid(expected_hash):
            print("Error: expected_hash must be a valid 64-char hex SHA-256.")
            sys.exit(1)
    
    if not Path(file_route).is_file():                  # Error case.
        print(f"Error: '{file_route}' does not exist or is not a file.")
        sys.exit(1)

   
    try:
        actual_hash = calculateSHA256(file_route)
    except PermissionError:                             # Error case.
        print(f"Error: permission denied for '{file_route}'")
        sys.exit(1)
    
    print(f"SHA-256: {actual_hash}")

    if expected_hash is not None:
        if actual_hash == expected_hash:
            print("[OK] Match")
        else:
            print("[WARN] Not match")
            sys.exit(1)

if __name__ == "__main__": 
    main()

# End X - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - X