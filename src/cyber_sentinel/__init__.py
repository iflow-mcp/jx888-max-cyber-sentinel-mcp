"""
Cyber Sentinel MCP Server

A comprehensive threat intelligence aggregation MCP server that provides
unified access to multiple threat intelligence sources for security analysis.
"""

__version__ = "0.1.0"
__author__ = "Zeng Junxiang"
__email__ = "jx888jx888@gmail.com"

from .server import app

__all__ = ["app"]
