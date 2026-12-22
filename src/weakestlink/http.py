"""The web session shared by every lookup."""

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

TIMEOUT = 30


def new_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD", "POST"],  # the only POST endpoint used just reads
    )
    session.mount("https://", HTTPAdapter(max_retries=retry))
    return session
