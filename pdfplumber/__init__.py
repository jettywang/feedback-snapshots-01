__all__ = [
    "__version__",
    "utils",
    "pdfminer",
    "open",
    "repair",
    "set_debug",
    "classification",
]

import pdfminer
import pdfminer.pdftypes

from . import classification, utils
from ._version import __version__
from .pdf import PDF
from .repair import repair

open = PDF.open
