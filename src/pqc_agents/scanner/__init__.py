"""Finds what a service exposes and which cryptography it uses. It only reads; it never changes the target."""

from .run import scan

__all__ = ["scan"]
