"""
generate_sample_data.py
------------------------
Writes the UNLABELLED demo file you upload on the Traffic Analysis page.
It uses a different random seed from the labelled training set, so the
models are analysing traffic they have never seen.

Run:  python data/generate_sample_data.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from generate_labeled_data import generate, write_csv  # noqa: E402

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    write_csv(generate(1000, seed=2024, days=3), os.path.join(here, "sample_network_traffic.csv"), labeled=False)
