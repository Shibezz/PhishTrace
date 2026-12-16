import json
from time import monotonic

import requests


def request_json(session: requests.Session, method: str, url: str, **kwargs) -> tuple[str, object]:
    deadline = monotonic() + 12
    try:
        with session.request(method, url, stream=True, timeout=(3, 6),
                             allow_redirects=False, **kwargs) as response:
            status = response.status_code
            if status in (401, 403):
                return 'denied', None
            if status == 429:
                return 'rate_limited', None
            if status != 200:
                return 'unavailable', None
            data = bytearray()
            for chunk in response.iter_content(chunk_size=16_384):
                if monotonic() >= deadline:
                    return 'timeout', None
                data.extend(chunk)
                if len(data) > 2_000_000:
                    return 'response_too_large', None
    except requests.Timeout:
        return 'timeout', None
    except requests.RequestException:
        return 'unavailable', None
    try:
        return 'ok', json.loads(data)
    except (ValueError, RecursionError):
        return 'invalid_response', None
