import logging
import os

from pythonjsonlogger import jsonlogger


logger = logging.getLogger("incident-platform-api")
logger.setLevel(logging.INFO)
formatter = jsonlogger.JsonFormatter(
    "%(asctime)s %(levelname)s %(name)s %(message)s %(exc_info)s"
)

if not logger.handlers:
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    log_file = os.getenv("APPLICATION_LOG_FILE", "").strip()
    if log_file:
        try:
            os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
            file_handler = logging.FileHandler(log_file)
        except OSError as error:
            logger.warning(
                "File logging unavailable; using console logging only",
                extra={"log_file": log_file, "error": str(error)},
            )
        else:
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
