"""
SankofaEye — Brand settings

Single source for every brand string shown in reports and the web dashboard.
Values come from the `brand:` block of config.yaml; there are no hardcoded
organisation defaults here.
"""

import os

import yaml

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG = os.path.join(REPO_ROOT, "config.yaml")


def brand(config: dict) -> dict:
    """Normalised brand dict from a loaded config (missing keys → "")."""
    b = (config or {}).get("brand", {}) or {}
    name = str(b.get("name") or "")
    return {
        "name":        name,
        "tool":        str(b.get("tool") or "SankofaEye"),
        "version":     str(b.get("version") or ""),
        "analyst":     str(b.get("analyst") or ""),
        "prepared_by": str(b.get("prepared_by") or name),
        "website":     str(b.get("website") or ""),
        "logo":        str(b.get("logo") or ""),
    }


def logo_path(config: dict):
    """Path to brand.logo if it points to an existing file, else None."""
    logo = brand(config)["logo"].strip()
    if not logo:
        return None
    path = logo if os.path.isabs(logo) else os.path.join(REPO_ROOT, logo)
    return path if os.path.isfile(path) else None


def load_brand(path: str = DEFAULT_CONFIG) -> dict:
    """Brand dict read straight from config.yaml (for the web app)."""
    try:
        with open(path, "r") as f:
            return brand(yaml.safe_load(f) or {})
    except (OSError, yaml.YAMLError):
        return brand({})
