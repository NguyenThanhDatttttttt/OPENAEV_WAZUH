from dotenv import load_dotenv
import os

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

GEMINI_MODEL = os.getenv(
    "GEMINI_MODEL",
    "gemini-2.5-flash",
)

import os

from dotenv import load_dotenv


load_dotenv()


OPENAEV_URL = os.getenv(
    "OPENAEV_URL",
    "http://localhost:8080"
)

OPENAEV_TOKEN = os.getenv(
    "OPENAEV_TOKEN"
)


WAZUH_INDEXER_URL = os.getenv(
    "WAZUH_INDEXER_URL",
    "https://localhost:9200"
)

WAZUH_INDEXER_USERNAME = os.getenv(
    "WAZUH_INDEXER_USERNAME"
)

WAZUH_INDEXER_PASSWORD = os.getenv(
    "WAZUH_INDEXER_PASSWORD"
)