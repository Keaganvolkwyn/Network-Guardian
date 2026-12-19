"""Inventory input for the offline regression exercise."""
from pathlib import Path
from discovery import load_assets


def load_inventories(root=None):
    root = Path(root) if root else Path(__file__).resolve().parents[1]
    return load_assets(root/'data/baseline.csv'), load_assets(root/'data/discovered.csv')
