"""Hermetic private-mode settings; never use real credentials in tests."""
import os

os.environ["SENTINEL_PUBLIC_DEMO"] = "0"
os.environ["SENTINEL_ADMIN_TOKEN"] = "test-only-" + "x" * 44
os.environ["SENTINEL_PRIVATE_ORIGIN"] = "https://testserver"
