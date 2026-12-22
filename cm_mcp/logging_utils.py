"""Small stdlib-only logging helpers used by CompMaster modules.

The helpers never configure global logging handlers; importing a logger is
side-effect free (a NullHandler only prevents ``logging.lastResort`` from
writing unexpected stderr noise when the host has not configured logging).
"""

from __future__ import annotations

import logging


def get_logger(name: str) -> logging.Logger:
    """Return a module logger without configuring global logging state."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


def log_exception(
    logger: logging.Logger,
    message: str,
    exc: BaseException,
    *,
    level: int = logging.DEBUG,
) -> None:
    """Log an exception with its type, message and traceback."""
    logger.log(level, "%s: %s: %s", message, type(exc).__name__, exc, exc_info=exc)
