"""A fresh receiver with installed public trust and only the two delivered messages."""
import argparse
from pathlib import Path
import sys
import external_prefix_caps as caps
from single_successor_service import cold

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('kind');p.add_argument('questions',type=Path);p.add_argument('response',type=Path)
    a=p.parse_args()
    sys.stdout.buffer.write(caps.encode(cold(a.case,a.kind,a.questions.read_bytes(),a.response.read_bytes())))
