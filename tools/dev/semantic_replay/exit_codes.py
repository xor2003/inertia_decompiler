"""Process exit statuses of the semantic replay operator interface.

Layer: Tooling/development harness.
Responsibility: name the four exit statuses so that the case pipeline and the
replay observation report them without importing each other. For every new
check 0 means all requested checks are satisfied in their declared scope, 1 a
demonstrated difference, 2 invalid input or an infrastructure error and 3
incomplete work; the precedence is 2, 1, 3, 0.
"""

from __future__ import annotations

__all__ = ["EXIT_DIFFERENCE", "EXIT_INCOMPLETE", "EXIT_INVALID", "EXIT_RESOURCE", "EXIT_SATISFIED"]

EXIT_SATISFIED: int = 0
EXIT_DIFFERENCE: int = 1
EXIT_INVALID: int = 2
EXIT_INCOMPLETE: int = 3
#: The harness itself failed on a resource, such as a full disk during publication; nothing was decided.
EXIT_RESOURCE: int = 4
