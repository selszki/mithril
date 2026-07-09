# Local LLM module
from .local_engine import (
    complete, embed, ollama_health, pull_model,
    generate_report_locally, plausibility_check_locally,
    USE_LOCAL, OLLAMA_MODEL, OLLAMA_BASE,
)
