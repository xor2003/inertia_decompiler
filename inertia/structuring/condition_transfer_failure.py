# cython: language_level=3, infer_types=True
"""Layer: Structuring.
Responsibility: publish a failed typed-condition transfer at the structuring
boundary as a typed record with its cause. Structuring continues without the
evidence; the failure is never silent.
Owns typed failure contracts.
Do not perform alias-state ownership, widening, lowering/materialization, structuring, rewrite, postprocess, or CLI/reporting work here
"""

from __future__ import annotations

import dataclasses
import logging
import typing
from types import FrameType, TracebackType

import cython

_logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True, )
class TypedConditionTransferFailure8616:
    """One typed-condition transfer that raised before the validation baseline."""

    function_addr: cython.longlong
    error_type: str
    message: str
    #: Innermost Inertia frame of the cause, ``file:line in function``.
    cause: str


def _frame_label_8616(frame: FrameType) -> str:
    """Render one frame as ``file:line in function``."""
    code = frame.f_code
    filename = str(code.co_filename or "")
    return f"{filename.rsplit('/', 1)[-1]}:{frame.f_lineno} in {code.co_name}"


def _innermost_inertia_frame_8616(error: BaseException) -> str:
    """Name the innermost traceback frame that lies in an Inertia owner.

    With no project frame the innermost frame of any file is named, so a
    carried traceback always identifies where the cause was raised.
    """
    link: TracebackType | None
    innermost = ""
    fallback = ""
    link = error.__traceback__
    while link is not None:
        fallback = _frame_label_8616(link.tb_frame)
        if "/inertia/" in link.tb_frame.f_code.co_filename or "/tools/" in link.tb_frame.f_code.co_filename:
            innermost = fallback
        link = link.tb_next
    return innermost or fallback


def publish_typed_condition_transfer_failure_8616(
    codegen: object, function_addr: cython.longlong, error: BaseException,
) -> TypedConditionTransferFailure8616:
    """Log and retain one transfer failure on the codegen.

    Dynamic boundary: ``codegen`` is the third-party angr codegen surface, so
    the record is attached through its attribute namespace.
    """
    failure = TypedConditionTransferFailure8616(
        function_addr=int(function_addr),
        error_type=type(error).__name__,
        message=str(error)[:300],
        cause=_innermost_inertia_frame_8616(error),
    )
    typing.cast(typing.Any, codegen)._inertia_typed_condition_transfer_failure_8616 = failure
    _logger.warning(
        "[typed-condition-transfer] function=%#x refused: %s: %s at %s",
        int(function_addr), failure.error_type, failure.message, failure.cause or "<no project frame>",
    )
    return failure


__all__ = ["TypedConditionTransferFailure8616", "publish_typed_condition_transfer_failure_8616"]
