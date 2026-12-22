from .command import Result, check_command
from .page import check_page
from .logs import check_events, check_runmru

__version__ = "1.1.0"
__all__ = ["Result", "check_command", "check_page", "check_events", "check_runmru", "__version__"]
