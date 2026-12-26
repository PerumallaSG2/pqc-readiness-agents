"""Plans fixes for a scan report, applies the approved ones to a copy of the project, and can undo them."""

from .applier import apply
from .planner import plan
from .undo import rollback

__all__ = ["apply", "plan", "rollback"]
