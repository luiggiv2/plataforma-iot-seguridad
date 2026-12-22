import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATASETS = os.path.dirname(os.path.dirname(HERE))
if DATASETS not in sys.path:
    sys.path.insert(0, DATASETS)
