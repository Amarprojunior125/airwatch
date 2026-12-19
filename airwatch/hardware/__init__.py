"""Waveshare 1.44 inch LCD HAT driver files (vendored, MIT).

LCD_1in44.py imports LCD_Config as a top-level module. Register the vendored
copy under that name so the driver works from inside the airwatch package.
"""

import sys as _sys

from . import LCD_Config as _LCD_Config

_sys.modules.setdefault("LCD_Config", _LCD_Config)
