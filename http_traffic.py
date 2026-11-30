"""Read passive local HTTP observations and mark repeated rejected requests."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
import re
import socket


HTTP_PORT = 47031
MAX_PACKET = 4096
MAX_BATCH = 250
MAX_INTEGER = (1 << 53) - 1
OBSERVATION_FIELDS = {
    'time', 'client', 'method', 'path', 'status', 'request_bytes', 'response_bytes', 'duration_ms',
}
REJECTED_STATUSES = {400, 401, 403, 404, 405, 410, 415}
PATTERN_WINDOW = timedelta(seconds=10)
MAX_REJECTIONS = 512


def path_extension(path):
    name, separator, suffix = path.rsplit('/', 1)[-1].rpartition('.')
    if name and separator and re.fullmatch('[a-zA-Z0-9]{1,12}', suffix):
        return suffix.lower()
    return ''


@dataclass(frozen=True, slots=True)
class HttpEvent:
    time: datetime
    client: str
    method: str
    path: str
    status: int | None
    request_bytes: int | None
    response_bytes: int | None
    duration_ms: int

    @property
    def extension(self):
        return path_extension(self.path)


def decode_event(packet):
    """Ignore malformed metadata without disturbing monitoring."""
    if len(packet) > MAX_PACKET:
        return None
    try:
        data = json.loads(packet.decode('utf-8'))
        if not isinstance(data, dict) or data.keys() != OBSERVATION_FIELDS:
            return None
        raw_time, client, method, path = (data[name] for name in ('time', 'client', 'method', 'path'))
        if not isinstance(raw_time, str) or len(raw_time) > 40:
            return None
        observed = datetime.fromisoformat(raw_time)
        if observed.year < 1970 or observed.utcoffset() != timedelta(0):
            return None
        if not isinstance(client, str) or len(client) > 45 or '%' in client:
            return None
        client = str(ip_address(client))
    except (UnicodeError, ValueError, RecursionError):
        return None
    if not isinstance(method, str) or not re.fullmatch(r"[A-Z0-9!#$%&'*+.^_`|~-]{1,32}", method):
        return None
    if (not isinstance(path, str) or len(path) > 1024 or ('?' in path or '#' in path)
            or not (path.startswith('/') or path == '*') or not path.isprintable()):
        return None
    status = data['status']
    if status is not None and (type(status) is not int or not 100 <= status <= 999):
        return None
    request_bytes, response_bytes, duration = (data[name] for name in ('request_bytes', 'response_bytes', 'duration_ms'))
    for value in (request_bytes, response_bytes, duration):
        if value is not None and (type(value) is not int or not 0 <= value <= MAX_INTEGER):
            return None
    if duration is None:
        return None
    return HttpEvent(observed.astimezone(timezone.utc), client, method, path,
                     status, request_bytes, response_bytes, duration)


class HttpReceiver:
    def __init__(self, port=HTTP_PORT):
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self._socket.bind(('127.0.0.1', port))
            self._socket.setblocking(False)
            self.port = self._socket.getsockname()[1]
        except OSError:
            self._socket.close()
            raise
        self._after = None

    def read(self):
        events = []
        for _ in range(MAX_BATCH):
            try:
                packet, _ = self._socket.recvfrom(MAX_PACKET + 1)
            except BlockingIOError:
                break
            except OSError as error:
                if error.errno == 10040 or getattr(error, 'winerror', None) == 10040:
                    continue  # Windows discards an oversized UDP datagram and reports WSAEMSGSIZE.
                raise
            event = decode_event(packet)
            if event and (self._after is None or event.time > self._after):
                events.append(event)
        return events

    def discard(self):
        # Earlier requests can finish and reach the socket after the display is cleared.
        self._after = datetime.now(timezone.utc)

    def close(self):
        self._socket.close()


class HttpPatterns:
    def __init__(self):
        self.clear()

    def clear(self):
        self._latest = None
        self._rejections = {}

    def observe(self, event):
        if event.status not in REJECTED_STATUSES:
            return ''
        self._latest = max(self._latest, event.time) if self._latest else event.time
        cutoff = self._latest - PATTERN_WINDOW
        if event.time < cutoff:
            return ''
        self._rejections = {key: time for key, time in self._rejections.items() if time >= cutoff}
        key = event.client, event.path
        previous = self._rejections.pop(key, event.time)
        self._rejections[key] = max(previous, event.time)
        if len(self._rejections) > MAX_REJECTIONS:
            del self._rejections[next(iter(self._rejections))]

        paths = [path for client, path in self._rejections if client == event.client]
        if event.extension:
            stem = event.path.rpartition('.')[0]
            extensions = {path_extension(path) for path in paths if path.rpartition('.')[0] == stem}
            if len(extensions - {''}) >= 3:
                return '확장자 탐색 의심'
        if len(paths) >= 5:
            return '여러 경로 탐색 의심'
        return ''
