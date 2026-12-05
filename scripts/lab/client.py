"""Credential-separating client. Reads only the broker CALLER token, not the PAT."""
import json
from pathlib import Path
import stat
import urllib.error
import urllib.parse
import urllib.request
import uuid


class ClientError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Client:
    def __init__(self, config_path):
        value = json.loads(Path(config_path).read_text())
        if not isinstance(value, dict) or set(value) != {'broker_url','caller_token_file'}:
            raise ClientError('invalid client configuration')
        url = value['broker_url']
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('','/'):
            raise ClientError('invalid fixed broker origin')
        secret = Path(value['caller_token_file'])
        info = secret.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ClientError('private caller token file required')
        self._token = secret.read_text().strip()
        if len(self._token)<32 or any(c.isspace() for c in self._token):
            raise ClientError('invalid caller token')
        self._origin = url.rstrip('/')
        self._http = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def _request(self, method, path, data=None):
        body = None if data is None else json.dumps(data).encode()
        request = urllib.request.Request(self._origin+path,body,
            {'Authorization':'Bearer '+self._token,'Content-Type':'application/json'},method=method)
        try:
            with self._http.open(request,timeout=25) as response:
                raw = response.read(65537)
                if len(raw)>65536:
                    raise ClientError('broker response too large')
                return json.loads(raw)
        except (OSError, ValueError, urllib.error.URLError):
            # No URL/header/error-body leakage into LLM context or public logs.
            raise ClientError('broker request failed; check private service status') from None

    def capabilities(self):
        return self._request('GET','/v1/capabilities')

    @staticmethod
    def session_id(value):
        try:
            parsed=uuid.UUID(value)
            if parsed.version!=4 or str(parsed)!=value:
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise ClientError('invalid opaque session ID') from None
        return value

    def start(self, profile):
        if profile not in ('android-preflight','windows-preflight'):
            raise ClientError('only harmless preflight profiles are available')
        return self._request('POST','/v1/sessions',{'session_id':str(uuid.uuid4()),'profile':profile})

    def status(self, session_id):
        return self._request('POST','/v1/sessions/'+self.session_id(session_id)+'/refresh',{})

    def cancel(self, session_id):
        return self._request('POST','/v1/sessions/'+self.session_id(session_id)+'/cancel',{})
