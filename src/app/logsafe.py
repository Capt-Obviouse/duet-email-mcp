"""Keep third-party loggers from writing request or mail data.

The MCP SDK and ``imapclient`` can log exceptions, commands and responses at DEBUG (``imapclient``
routes imaplib's protocol trace, headers and bodies included, to ``imapclient.imaplib``). Their
loggers are pinned to WARNING and every line they do emit is cut to its static template and the
exception's type name. Setting the level on the library's own logger means a DEBUG root logger
(for example Lambda's ``AWS_LAMBDA_LOG_LEVEL``) cannot switch the trace on.
"""

from __future__ import annotations

import logging


class RedactLibraryLogs(logging.Filter):
    """Keep library log lines to their static template and exception type.

    With ``args`` cleared, ``getMessage()`` returns the template unformatted; the traceback and
    stack are dropped and only the exception's type name is appended.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        exc = record.exc_info[1] if record.exc_info else None
        record.msg = str(record.msg)
        if exc is not None:
            record.msg += f" ({type(exc).__name__})"
        record.args = None
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


REDACT = RedactLibraryLogs()


def quiet_loggers(root: str, *children: str) -> None:
    """``root`` and every logger under it (existing ones and the named ``children``): WARNING and
    above only, each line redacted. Call again after the library creates loggers lazily."""
    for name in children:
        logging.getLogger(f"{root}.{name}")
    names = [n for n in logging.Logger.manager.loggerDict if n == root or n.startswith(f"{root}.")]
    for name in {root, *names}:
        lib_logger = logging.getLogger(name)
        lib_logger.setLevel(logging.WARNING)
        if REDACT not in lib_logger.filters:
            lib_logger.addFilter(REDACT)
